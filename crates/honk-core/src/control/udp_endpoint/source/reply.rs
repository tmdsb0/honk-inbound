use super::super::driver::DriverReplySocket;
use super::*;
use crate::control::inbound::wrap_reply_addr;

pub(in crate::control::udp_endpoint) enum SourceReplyTarget {
    Flow {
        endpoint: Arc<UdpEndpoint>,
        source: SocketAddr,
    },
    Foreign(SocketAddr),
    Drop,
}

struct ForeignReplyGuard<'a>(&'a SourceOwner);

impl Drop for ForeignReplyGuard<'_> {
    fn drop(&mut self) {
        self.0.state.lock().active_foreign_reply = None;
    }
}

impl UdpEndpointPool {
    /// Admits a reply to the bound flow in one endpoint-map observation: the
    /// entry must be a live `Ready` view of this owner whose source is still
    /// attached. Nothing awaits between lookup and delivery, so there is no
    /// second lookup to revalidate generation, token, or endpoint identity.
    pub(in crate::control::udp_endpoint) fn classify_source_reply(
        &self,
        owner: &SourceOwner,
        peer: SocketAddr,
    ) -> SourceReplyTarget {
        let key = match owner.scope.reply {
            ReplyProjection::ActualPeer => EndpointKey::new(owner.scope.client, peer),
            ReplyProjection::RewriteTo(original) => EndpointKey::new(owner.scope.client, original),
        };
        let Some(entry) = self.endpoints.get(&key) else {
            return match owner.scope.reply {
                ReplyProjection::ActualPeer => {
                    let state = owner.state.lock();
                    if state
                        .retired_reply_peers
                        .contains(&normalize_socket_addr(peer))
                    {
                        SourceReplyTarget::Drop
                    } else {
                        SourceReplyTarget::Foreign(peer)
                    }
                }
                ReplyProjection::RewriteTo(_) => SourceReplyTarget::Drop,
            };
        };
        match entry.value() {
            EndpointEntry::Ready(ready)
                if ready.alive.load(Ordering::Acquire)
                    && !ready.endpoint.dead.load(Ordering::Acquire)
                    && ready.endpoint.begin_source_reply(owner.id) =>
            {
                SourceReplyTarget::Flow {
                    endpoint: Arc::clone(&ready.endpoint),
                    source: match owner.scope.reply {
                        ReplyProjection::ActualPeer => peer,
                        ReplyProjection::RewriteTo(original) => original,
                    },
                }
            }
            EndpointEntry::Initializing(_)
            | EndpointEntry::Ready(_)
            | EndpointEntry::Retiring { .. } => SourceReplyTarget::Drop,
        }
    }

    fn admit_foreign_source_reply<'a>(
        &self,
        owner: &'a SourceOwner,
        peer: SocketAddr,
    ) -> Option<ForeignReplyGuard<'a>> {
        if self
            .sources
            .get(&owner.scope)
            .is_none_or(|entry| entry.id != owner.id)
        {
            return None;
        }
        let entry = self
            .endpoints
            .entry(EndpointKey::new(owner.scope.client, peer));
        if !matches!(entry, dashmap::mapref::entry::Entry::Vacant(_)) {
            return None;
        }
        let mut state = owner.state.lock();
        let peer = normalize_socket_addr(peer);
        if !matches!(owner.scope.reply, ReplyProjection::ActualPeer)
            || state.retirement.is_some()
            || state.retired_reply_peers.contains(&peer)
            || state.active_foreign_reply.is_some()
        {
            return None;
        }
        state.active_foreign_reply = Some(peer);
        Some(ForeignReplyGuard(owner))
    }

    /// A foreign reply belongs to one of this owner's flows, whose dialed
    /// tuple did not match the reply source. Refresh activity on all of them
    /// so a flow whose replies arrive from another address stays alive.
    fn note_owner_reply_activity(&self, owner: &SourceOwner) {
        for entry in self.endpoints.iter() {
            if let EndpointEntry::Ready(ready) = entry.value()
                && let EndpointTransport::Source(source) = &ready.endpoint.transport
                && source.owner.id == owner.id
            {
                ready.endpoint.note_reply_activity();
            }
        }
    }

    /// A foreign reply that missed admission is still activity for a live
    /// owner when neither the peer nor its tuple is fenced, dead, or claimed
    /// by another flow: the carrier delivered a datagram for this scope.
    /// Fenced peers, retiring owners, and misdirected tuples stay silent.
    fn foreign_reply_refreshes_owner(&self, owner: &SourceOwner, peer: SocketAddr) -> bool {
        if !owner.is_ready()
            || !matches!(owner.scope.reply, ReplyProjection::ActualPeer)
            || self
                .sources
                .get(&owner.scope)
                .is_none_or(|entry| entry.id != owner.id)
        {
            return false;
        }
        let normalized = normalize_socket_addr(peer);
        {
            let state = owner.state.lock();
            if state.retirement.is_some() || state.retired_reply_peers.contains(&normalized) {
                return false;
            }
        }
        match self
            .endpoints
            .get(&EndpointKey::new(owner.scope.client, peer))
        {
            None => true,
            Some(entry) => matches!(entry.value(), EndpointEntry::Initializing(_)),
        }
    }
}

pub(super) enum SourceReplyDisposition {
    Delivered,
    Observed,
    Drop,
    /// The reply matched a live owner (and endpoint) but could not be
    /// delivered; it still counts as activity for the idle clocks.
    DroppedLive,
}

/// Sends one reply within `TRANSPORT_SEND_TIMEOUT`. An immediately writable
/// socket completes synchronously, so the timer is armed only when the send
/// would block.
async fn send_reply(socket: &UdpSocket, data: &[u8], client: SocketAddr) -> bool {
    match socket.try_send_to(data, client) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => matches!(
            tokio::time::timeout(TRANSPORT_SEND_TIMEOUT, socket.send_to(data, client)).await,
            Ok(Ok(_))
        ),
        Err(_) => false,
    }
}

pub(super) async fn deliver_source_reply(
    pool: &UdpEndpointPool,
    owner: &SourceOwner,
    peer: SocketAddr,
    data: &[u8],
) -> SourceReplyDisposition {
    match pool.classify_source_reply(owner, peer) {
        SourceReplyTarget::Flow { endpoint, source } => {
            endpoint.native.reply_received();
            if endpoint
                .source_reply_socket()
                .requires_client_family_match()
                && source.is_ipv4() != owner.scope.client.is_ipv4()
            {
                // The tuple matched a live flow, so the carrier is still
                // delivering: refresh activity even though this reply is
                // dropped for its address family.
                endpoint.note_reply_activity();
                endpoint
                    .native
                    .dropped("reply_family_mismatch", Some("reply_family_mismatch"));
                return SourceReplyDisposition::DroppedLive;
            }
            #[cfg(test)]
            {
                let hook = endpoint.source_reply_hook.lock().clone();
                if let Some(hook) = hook {
                    hook.entered.notify_one();
                    hook.release.notified().await;
                }
            }
            // The header carries the peer that actually sent the reply;
            // the flow target's `source` may be rewritten for the client.
            let delivered = match endpoint.source_reply_socket() {
                DriverReplySocket::Socks5(relay) => {
                    send_reply(relay, &wrap_reply_addr(peer, data), owner.scope.client).await
                }
                DriverReplySocket::Bounded(socket) => {
                    send_reply(socket, data, owner.scope.client).await
                }
                #[cfg(test)]
                DriverReplySocket::Untracked(socket) => {
                    send_reply(socket, data, owner.scope.client).await
                }
            };
            if !delivered {
                endpoint.note_reply_activity();
                endpoint
                    .native
                    .dropped("client_delivery_failed", Some("client_send_failed"));
                debug!("UDP source reply delivery failed");
                return SourceReplyDisposition::Observed;
            }
            endpoint.mark_reply();
            if let Some(elapsed) = endpoint.take_first_reply_metric() {
                owner.stats.record_udp_first_reply_latency(elapsed);
            }
            endpoint.record_source_reply(data.len() as u64);
            SourceReplyDisposition::Delivered
        }
        SourceReplyTarget::Foreign(source) => {
            // A SOCKS5 flow wraps a foreign reply through its relay socket
            // like any other reply; a raw flow keeps the foreign anyfrom
            // socket, whose source is the replying peer.
            let sink = owner.reply_sink();
            if sink
                .as_ref()
                .is_none_or(DriverReplySocket::requires_client_family_match)
                && source.is_ipv4() != owner.scope.client.is_ipv4()
            {
                return SourceReplyDisposition::Drop;
            }
            let wrapped;
            let foreign_socket;
            let (socket, payload): (&UdpSocket, &[u8]) = match &sink {
                Some(DriverReplySocket::Socks5(relay)) => {
                    wrapped = wrap_reply_addr(source, data);
                    (relay, wrapped.as_slice())
                }
                _ => {
                    foreign_socket = match pool.foreign_replies.get(source) {
                        Ok(socket) => socket,
                        Err(error) => {
                            debug!("UDP foreign reply socket creation failed: {}", error);
                            return SourceReplyDisposition::Observed;
                        }
                    };
                    (foreign_socket.as_ref(), data)
                }
            };
            let Some(_reply) = pool.admit_foreign_source_reply(owner, source) else {
                if pool.foreign_reply_refreshes_owner(owner, source) {
                    pool.note_owner_reply_activity(owner);
                    return SourceReplyDisposition::DroppedLive;
                }
                return SourceReplyDisposition::Drop;
            };
            #[cfg(test)]
            {
                let hook = owner.foreign_reply_hook.lock().clone();
                if let Some(hook) = hook {
                    hook.entered.notify_one();
                    hook.release.notified().await;
                }
            }
            if !send_reply(socket, payload, owner.scope.client).await {
                debug!("UDP foreign reply delivery failed");
                SourceReplyDisposition::Observed
            } else {
                owner.node_tracker.add_bytes(0, data.len() as u64);
                pool.note_owner_reply_activity(owner);
                SourceReplyDisposition::Delivered
            }
        }
        SourceReplyTarget::Drop => SourceReplyDisposition::Drop,
    }
}
