use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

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

/// How long a node's client address is left alone after it dropped a connection or refused a
/// dial. Survivors keep advertising a dead leader until their own election timeout fires
/// (~360ms with default `RaftTimings`), and on Windows a refused loopback connect alone blocks
/// ~2s in SYN retransmits, so re-dialing immediately only stalls the failover.
/// Must stay well below the failover retry budget (`FAILOVER_ATTEMPTS` x ~41ms).
const DIAL_BACKOFF: Duration = Duration::from_millis(750);
const FAILOVER_ATTEMPTS: usize = 25;

/// Partition-aware Smart Client providing **1-Hop Direct-to-Leader Routing**, automatic
/// topology refresh, and transparent idempotent failover (reusing the same SDK `UuidV7`).
pub struct ZroClusterClient {
    seeds: Vec<String>,
    opts: ClusterOptions,
    topology: TopologySnapshot,
    conns: FxHashMap<NodeId, ZroClient>,
    /// Client address -> earliest `Instant` its next dial may be attempted.
    dial_backoff: FxHashMap<String, Instant>,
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
                            dial_backoff: FxHashMap::default(),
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
                        if let Some(addr) = self.topology.node_addr(nid).map(str::to_owned) {
                            self.back_off(&addr);
                        }
                    }
                }
            }
        }
        for addr in &self.seeds.clone() {
            if !self.in_backoff(addr)
                && let Ok(mut cli) = self.dial_node(addr)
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

        self.on_partition_leader(subject, |cli| cli.publish_quorum(subject, payload, opts))
    }

    /// Send `CANCEL(msg_uuid)` directly 1-hop to the Partition Leader with automatic failover.
    pub fn cancel(&mut self, subject: &str, msg_uuid: UuidV7) -> Result<CancelAckInfo> {
        self.on_partition_leader(subject, |cli| cli.cancel(subject, msg_uuid))
    }

    /// Send `UPDATE(msg_uuid)` directly 1-hop to the Partition Leader with automatic failover.
    pub fn update(
        &mut self,
        subject: &str,
        msg_uuid: UuidV7,
        opts: UpdateOptions<'_>,
    ) -> Result<UpdateAckInfo> {
        self.on_partition_leader(subject, |cli| cli.update(subject, msg_uuid, opts.clone()))
    }

    /// Run `op` on the leader of `subject`'s partition, following leader failover: poll the
    /// topology until a surviving node advertises the new leader, then retry there.
    fn on_partition_leader<T>(
        &mut self,
        subject: &str,
        mut op: impl FnMut(&mut ZroClient) -> Result<T>,
    ) -> Result<T> {
        let mut last_err = ClientError::Disconnected;
        for attempt in 0..FAILOVER_ATTEMPTS {
            let pid = partition_for_subject(subject, self.topology.num_partitions);
            // A leader that just failed is in dial backoff: wait for the survivors to advertise
            // its successor instead of re-dialing it. The final attempt dials regardless, so
            // waiting out a backoff can never be what exhausts the retry budget.
            let last_resort = attempt + 1 == FAILOVER_ATTEMPTS;
            let leader = self
                .topology
                .leader_for(pid)
                .map(|(id, a)| (id, a.to_owned()))
                .filter(|(_, addr)| last_resort || !self.in_backoff(addr));
            let Some((leader_id, leader_addr)) = leader else {
                thread::sleep(Duration::from_millis(40));
                let _ = self.refresh_topology();
                continue;
            };

            let res = self
                .conn_for_node(leader_id, &leader_addr)
                .and_then(&mut op);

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
                    self.back_off(&leader_addr);
                    thread::sleep(Duration::from_millis(40));
                    let _ = self.refresh_topology();
                }
            }
        }
        Err(last_err)
    }

    /// Dial `addr` and arm [`DIAL_BACKOFF`] for it on failure. Callers check [`Self::in_backoff`].
    fn dial_node(&mut self, addr: &str) -> Result<ZroClient> {
        let res = dial(addr, &self.opts);
        if res.is_err() {
            self.back_off(addr);
        }
        res
    }

    /// Arm the dial backoff for `addr`. An armed backoff is never extended, so waiting one out
    /// must not push the next real dial further away.
    fn back_off(&mut self, addr: &str) {
        if !self.in_backoff(addr) {
            self.dial_backoff
                .insert(addr.to_owned(), Instant::now() + DIAL_BACKOFF);
        }
    }

    fn in_backoff(&self, addr: &str) -> bool {
        self.dial_backoff
            .get(addr)
            .is_some_and(|until| Instant::now() < *until)
    }

    fn conn_for_node(&mut self, node_id: NodeId, addr: &str) -> Result<&mut ZroClient> {
        if !self.conns.contains_key(&node_id) {
            let cli = self.dial_node(addr)?;
            self.conns.insert(node_id, cli);
        }
        Ok(self.conns.get_mut(&node_id).unwrap())
    }
}

#[cfg(test)]
mod tests;
