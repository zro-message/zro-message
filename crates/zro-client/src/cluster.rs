use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustc_hash::FxHashMap;
use rustls::ClientConfig;
use zro_cluster::{NodeId, TopologySnapshot, partition_for_subject};
use zro_proto::{CancelAckInfo, UpdateAckInfo, UuidV7};

use crate::{ClientError, ClientOptions, PublishOptions, Result, UpdateOptions, ZroClient};

/// Connection options for [`ZroClusterClient`]: per-node [`ClientOptions`] (timeouts, auth
/// token, buffer bounds, reconnect) plus optional TLS. Applied to every node connection the
/// smart client opens, so clusters behind `zrod --auth-token` / `--tls-listen` are usable
/// (audit sec#5).
#[derive(Clone, Default)]
pub struct ClusterOptions {
    /// Options for each underlying [`ZroClient`] connection.
    pub client: ClientOptions,
    /// `(server_name, tls_config)`. When set, every node connection uses TLS 1.3 with the
    /// given SNI name (typically the broker certificate hostname).
    pub tls: Option<(String, Arc<ClientConfig>)>,
}

impl ClusterOptions {
    /// Authenticate every node connection against `zrod --auth-token` (audit sec#5).
    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.client.auth_token = Some(token.into());
        self
    }

    /// Enable TLS 1.3 for every node connection using `server_name` as the SNI.
    pub fn with_tls(
        mut self,
        server_name: impl Into<String>,
        tls_config: Arc<ClientConfig>,
    ) -> Self {
        self.tls = Some((server_name.into(), tls_config));
        self
    }

    /// Replace the per-connection [`ClientOptions`] (timeouts, buffer bounds, reconnect).
    pub fn with_client_options(mut self, client: ClientOptions) -> Self {
        self.client = client;
        self
    }
}

/// Open one node connection using the cluster-wide options (plain TCP or TLS 1.3).
fn dial(addr: &str, opts: &ClusterOptions) -> Result<ZroClient> {
    match &opts.tls {
        Some((server_name, cfg)) => ZroClient::connect_tls_with_options(
            addr,
            server_name.as_str(),
            Arc::clone(cfg),
            opts.client.clone(),
        ),
        None => ZroClient::connect_with_options(addr, opts.client.clone()),
    }
}

/// Partition-aware Smart Client providing **1-Hop Direct-to-Leader Routing**, automatic
/// topology refresh, and transparent idempotent failover (reusing the same SDK `UuidV7`).
pub struct ZroClusterClient {
    seeds: Vec<String>,
    opts: ClusterOptions,
    topology: TopologySnapshot,
    conns: FxHashMap<NodeId, ZroClient>,
}

impl ZroClusterClient {
    /// Connect to any reachable seed node with default options
    /// (see [`Self::connect_with_options`]).
    pub fn connect(seeds: &[String]) -> Result<Self> {
        Self::connect_with_options(seeds, ClusterOptions::default())
    }

    /// Connect with explicit [`ClusterOptions`]: auth token, TLS, timeouts, reconnect
    /// (audit sec#5). Every node connection opened later reuses the same options.
    pub fn connect_with_options(seeds: &[String], opts: ClusterOptions) -> Result<Self> {
        let mut last_err = ClientError::Disconnected;
        for seed in seeds {
            match dial(seed.as_str(), &opts) {
                Ok(mut cli) => match cli.cluster_topology() {
                    Ok(topo) => {
                        let mut conns = FxHashMap::default();
                        conns.insert(topo.self_node_id, cli);
                        let mut all_seeds: Vec<String> = seeds.to_vec();
                        for (_, addr) in &topo.nodes {
                            if !all_seeds.contains(addr) {
                                all_seeds.push(addr.clone());
                            }
                        }
                        return Ok(Self {
                            seeds: all_seeds,
                            opts,
                            topology: topo,
                            conns,
                        });
                    }
                    Err(e) => last_err = e,
                },
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    pub fn topology(&self) -> &TopologySnapshot {
        &self.topology
    }

    /// Refresh the live partition placement map from any surviving cluster node.
    pub fn refresh_topology(&mut self) -> Result<&TopologySnapshot> {
        // Try existing open connections first, then seed addresses
        let existing_ids: Vec<NodeId> = self.conns.keys().copied().collect();
        for nid in existing_ids {
            if let Some(cli) = self.conns.get_mut(&nid) {
                match cli.cluster_topology() {
                    Ok(topo) => {
                        self.topology = topo;
                        return Ok(&self.topology);
                    }
                    Err(_) => {
                        self.conns.remove(&nid);
                    }
                }
            }
        }
        for addr in &self.seeds.clone() {
            if let Ok(mut cli) = dial(addr.as_str(), &self.opts)
                && let Ok(topo) = cli.cluster_topology()
            {
                let nid = topo.self_node_id;
                self.conns.insert(nid, cli);
                self.topology = topo;
                return Ok(&self.topology);
            }
        }
        Err(ClientError::Disconnected)
    }

    /// Publish directly 1-hop to the Partition Leader with `Tier::Quorum` (`RF=3`),
    /// automatically following leader failover while keeping the exact same `UuidV7` (idempotent!).
    pub fn publish_quorum(
        &mut self,
        subject: &str,
        payload: &[u8],
        mut opts: PublishOptions,
    ) -> Result<(UuidV7, u32)> {
        // Generate SDK UUIDv7 ONCE before retry loop so leader failover retries never duplicate!
        let uuid = opts.msg_uuid.unwrap_or_else(UuidV7::now);
        opts.msg_uuid = Some(uuid);

        let mut last_err = ClientError::Disconnected;
        for _attempt in 0..25 {
            let pid = partition_for_subject(subject, self.topology.num_partitions);
            let Some((leader_id, leader_addr)) = self
                .topology
                .leader_for(pid)
                .map(|(id, a)| (id, a.to_owned()))
            else {
                thread::sleep(Duration::from_millis(40));
                let _ = self.refresh_topology();
                continue;
            };

            let res = self
                .conn_for_node(leader_id, &leader_addr)
                .and_then(|cli| cli.publish_quorum(subject, payload, opts));

            match res {
                Ok(ok) => return Ok(ok),
                Err(e @ ClientError::NotLeader { .. }) => {
                    last_err = e;
                    thread::sleep(Duration::from_millis(30));
                    let _ = self.refresh_topology();
                }
                Err(e) => {
                    last_err = e;
                    self.conns.remove(&leader_id);
                    thread::sleep(Duration::from_millis(40));
                    let _ = self.refresh_topology();
                }
            }
        }
        Err(last_err)
    }

    /// Send `CANCEL(msg_uuid)` directly 1-hop to the Partition Leader with automatic failover.
    pub fn cancel(&mut self, subject: &str, msg_uuid: UuidV7) -> Result<CancelAckInfo> {
        let mut last_err = ClientError::Disconnected;
        for _attempt in 0..25 {
            let pid = partition_for_subject(subject, self.topology.num_partitions);
            let Some((leader_id, leader_addr)) = self
                .topology
                .leader_for(pid)
                .map(|(id, a)| (id, a.to_owned()))
            else {
                thread::sleep(Duration::from_millis(40));
                let _ = self.refresh_topology();
                continue;
            };

            let res = self
                .conn_for_node(leader_id, &leader_addr)
                .and_then(|cli| cli.cancel(subject, msg_uuid));

            match res {
                Ok(ok) => return Ok(ok),
                Err(e @ ClientError::NotLeader { .. }) => {
                    last_err = e;
                    thread::sleep(Duration::from_millis(30));
                    let _ = self.refresh_topology();
                }
                Err(e) => {
                    last_err = e;
                    self.conns.remove(&leader_id);
                    thread::sleep(Duration::from_millis(40));
                    let _ = self.refresh_topology();
                }
            }
        }
        Err(last_err)
    }

    /// Send `UPDATE(msg_uuid)` directly 1-hop to the Partition Leader with automatic failover.
    pub fn update(
        &mut self,
        subject: &str,
        msg_uuid: UuidV7,
        opts: UpdateOptions<'_>,
    ) -> Result<UpdateAckInfo> {
        let mut last_err = ClientError::Disconnected;
        for _attempt in 0..25 {
            let pid = partition_for_subject(subject, self.topology.num_partitions);
            let Some((leader_id, leader_addr)) = self
                .topology
                .leader_for(pid)
                .map(|(id, a)| (id, a.to_owned()))
            else {
                thread::sleep(Duration::from_millis(40));
                let _ = self.refresh_topology();
                continue;
            };

            let res = self
                .conn_for_node(leader_id, &leader_addr)
                .and_then(|cli| cli.update(subject, msg_uuid, opts.clone()));

            match res {
                Ok(ok) => return Ok(ok),
                Err(e @ ClientError::NotLeader { .. }) => {
                    last_err = e;
                    thread::sleep(Duration::from_millis(30));
                    let _ = self.refresh_topology();
                }
                Err(e) => {
                    last_err = e;
                    self.conns.remove(&leader_id);
                    thread::sleep(Duration::from_millis(40));
                    let _ = self.refresh_topology();
                }
            }
        }
        Err(last_err)
    }

    fn conn_for_node(&mut self, node_id: NodeId, addr: &str) -> Result<&mut ZroClient> {
        if !self.conns.contains_key(&node_id) {
            let cli = dial(addr, &self.opts)?;
            self.conns.insert(node_id, cli);
        }
        Ok(self.conns.get_mut(&node_id).unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_options_carry_auth_and_client_settings() {
        // sec#5 regression: cluster connections must be configurable with an auth token and
        // client-level options; plain `connect` keeps the previous default behavior.
        let opts = ClusterOptions::default()
            .with_client_options(ClientOptions::default().with_auto_reconnect(true))
            .with_auth_token("secret");
        assert_eq!(opts.client.auth_token.as_deref(), Some("secret"));
        assert!(opts.client.auto_reconnect);
        assert!(opts.tls.is_none());
    }
}
