//! The guest's `wasi:sockets/tcp-create-socket` and `udp-create-socket`,
//! decided by the plugin's grants.
//!
//! Each call opens a socket of the daemon's process. wasmtime-wasi 36 does so
//! for every guest and asks `allow_tcp` / `allow_udp` only when the socket is
//! used. [`crate::engine::HostEngine`] therefore links these two interfaces
//! over wasmtime-wasi's:
//!
//! - without a network grant that is still in force, a call is refused with
//!   `access-denied` and opens nothing;
//! - with one, an instance has at most [`MAX_OPEN_SOCKETS`] sockets at a time,
//!   TCP and UDP together. The next call gets `new-socket-limit` until the
//!   guest drops one.
//!
//! No other call opens a socket: `accept` needs a listening socket, and the
//! rules refuse every TCP `bind` (see [`crate::net`]).

use crate::capability::NetLiveness;
use crate::state::HostState;
use std::collections::HashSet;
use wasmtime::component::{Resource, ResourceTable};
use wasmtime_wasi::p2::bindings::sockets::network::{ErrorCode, IpAddressFamily};
use wasmtime_wasi::p2::bindings::sockets::tcp::TcpSocket;
use wasmtime_wasi::p2::bindings::sockets::udp::UdpSocket;
use wasmtime_wasi::p2::bindings::sockets::{tcp_create_socket, udp_create_socket};
use wasmtime_wasi::p2::SocketResult;
use wasmtime_wasi::WasiView;

/// Most sockets, TCP and UDP together, that one instance may have open.
pub const MAX_OPEN_SOCKETS: usize = 64;

/// The table entries of the sockets an instance created. Entries of dropped
/// sockets stay until the set is full.
#[derive(Debug, Default)]
pub(crate) struct OpenSockets(HashSet<u32>);

impl OpenSockets {
    /// Whether the instance has [`MAX_OPEN_SOCKETS`] sockets in `table`. A
    /// socket leaves the table only after the streams made from it, so an
    /// entry that is gone holds no descriptor any more.
    fn full(&mut self, table: &ResourceTable) -> bool {
        if self.0.len() >= MAX_OPEN_SOCKETS {
            self.0.retain(|rep| {
                table.get(&Resource::<TcpSocket>::new_borrow(*rep)).is_ok()
                    || table.get(&Resource::<UdpSocket>::new_borrow(*rep)).is_ok()
            });
        }
        self.0.len() >= MAX_OPEN_SOCKETS
    }
}

impl HostState {
    fn may_create_socket(&mut self) -> SocketResult<()> {
        let granted = self
            .inbound
            .as_ref()
            .is_some_and(|net| net.live.as_ref().is_none_or(NetLiveness::any_live));
        if !granted {
            tracing::debug!(plugin = %self.plugin_id, "socket refused: no network grant");
            return Err(ErrorCode::AccessDenied.into());
        }
        if self.sockets.full(&self.table) {
            tracing::debug!(
                plugin = %self.plugin_id,
                "socket refused: {MAX_OPEN_SOCKETS} are open"
            );
            return Err(ErrorCode::NewSocketLimit.into());
        }
        Ok(())
    }
}

impl tcp_create_socket::Host for HostState {
    fn create_tcp_socket(&mut self, family: IpAddressFamily) -> SocketResult<Resource<TcpSocket>> {
        self.may_create_socket()?;
        let socket = tcp_create_socket::Host::create_tcp_socket(&mut self.ctx(), family)?;
        self.sockets.0.insert(socket.rep());
        Ok(socket)
    }
}

impl udp_create_socket::Host for HostState {
    fn create_udp_socket(&mut self, family: IpAddressFamily) -> SocketResult<Resource<UdpSocket>> {
        self.may_create_socket()?;
        let socket = udp_create_socket::Host::create_udp_socket(&mut self.ctx(), family)?;
        self.sockets.0.insert(socket.rep());
        Ok(socket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{CapabilityContext, WasiGrants};
    use crate::engine::HostEngine;
    use crate::net::NetRules;
    use crate::state::{guest_store, ResourceLimits};
    use entangle_broker::{Broker, BrokerPolicy};
    use entangle_types::{plugin_id::PluginId, tier::Tier};
    use std::sync::Arc;
    use wasmtime::component::{Component, Instance};
    use wasmtime::Store;

    const ACCESS_DENIED: u32 = 1;
    const NEW_SOCKET_LIMIT: u32 = 10;

    /// Exports `fill-tcp` and `fill-udp`: create sockets until a call fails or
    /// 1000 are open, and return how many were created and the error code; and
    /// `drop-last`: drop the socket that was created last, which is a TCP
    /// socket for the argument 0 and a UDP socket for 1.
    const GUEST: &str = r#"(component
      (type $ec' (enum "unknown" "access-denied" "not-supported" "invalid-argument"
        "out-of-memory" "timeout" "concurrency-conflict" "not-in-progress" "would-block"
        "invalid-state" "new-socket-limit" "address-not-bindable" "address-in-use"
        "remote-unreachable" "connection-refused" "connection-reset" "connection-aborted"
        "datagram-too-large" "name-unresolvable" "temporary-resolver-failure"
        "permanent-resolver-failure"))
      (type $family' (enum "ipv4" "ipv6"))
      (import "wasi:sockets/network@0.2.0" (instance $network
        (alias outer 1 $ec' (type $e)) (export "error-code" (type (eq $e)))
        (alias outer 1 $family' (type $f)) (export "ip-address-family" (type (eq $f)))))
      (alias export $network "error-code" (type $ec))
      (alias export $network "ip-address-family" (type $family))
      (import "wasi:sockets/tcp@0.2.0" (instance $tcp
        (export "tcp-socket" (type (sub resource)))))
      (import "wasi:sockets/udp@0.2.0" (instance $udp
        (export "udp-socket" (type (sub resource)))))
      (alias export $tcp "tcp-socket" (type $tcp-socket))
      (alias export $udp "udp-socket" (type $udp-socket))
      (import "wasi:sockets/tcp-create-socket@0.2.0" (instance $tcp-create
        (alias outer 1 $ec (type $e')) (export "error-code" (type $e (eq $e')))
        (alias outer 1 $family (type $f')) (export "ip-address-family" (type $f (eq $f')))
        (alias outer 1 $tcp-socket (type $s')) (export "tcp-socket" (type $s (eq $s')))
        (export "create-tcp-socket" (func (param "address-family" $f)
          (result (result (own $s) (error $e)))))))
      (import "wasi:sockets/udp-create-socket@0.2.0" (instance $udp-create
        (alias outer 1 $ec (type $e')) (export "error-code" (type $e (eq $e')))
        (alias outer 1 $family (type $f')) (export "ip-address-family" (type $f (eq $f')))
        (alias outer 1 $udp-socket (type $s')) (export "udp-socket" (type $s (eq $s')))
        (export "create-udp-socket" (func (param "address-family" $f)
          (result (result (own $s) (error $e)))))))

      (core module $memory (memory (export "memory") 1))
      (core instance $mem (instantiate $memory))
      (core func $create-tcp (canon lower (func $tcp-create "create-tcp-socket")
        (memory (core memory $mem "memory"))))
      (core func $create-udp (canon lower (func $udp-create "create-udp-socket")
        (memory (core memory $mem "memory"))))
      (core func $drop-tcp (canon resource.drop $tcp-socket))
      (core func $drop-udp (canon resource.drop $udp-socket))

      (core module $m
        (import "host" "memory" (memory 1))
        (type $create (func (param i32 i32)))
        (import "host" "create-tcp" (func $create-tcp (type $create)))
        (import "host" "create-udp" (func $create-udp (type $create)))
        (import "host" "drop-tcp" (func $drop-tcp (param i32)))
        (import "host" "drop-udp" (func $drop-udp (param i32)))
        (table funcref (elem $create-tcp $create-udp))
        (global $last (mut i32) (i32.const 0))
        ;; The result: created at 16, code at 20.
        (func $fill (param $which i32) (result i32)
          (local $n i32)
          (i32.store (i32.const 20) (i32.const -1))
          (block $done
            (loop $next
              (call_indirect (type $create)
                (i32.const 0) (i32.const 0) (local.get $which))
              (if (i32.load8_u (i32.const 0))
                (then
                  (i32.store (i32.const 20) (i32.load8_u (i32.const 4)))
                  (br $done)))
              (global.set $last (i32.load (i32.const 4)))
              (local.set $n (i32.add (local.get $n) (i32.const 1)))
              (br_if $next (i32.lt_u (local.get $n) (i32.const 1000)))))
          (i32.store (i32.const 16) (local.get $n))
          (i32.const 16))
        (func (export "fill-tcp") (result i32) (call $fill (i32.const 0)))
        (func (export "fill-udp") (result i32) (call $fill (i32.const 1)))
        (func (export "drop-last") (param $which i32)
          (if (local.get $which)
            (then (call $drop-udp (global.get $last)))
            (else (call $drop-tcp (global.get $last))))))
      (core instance $i (instantiate $m (with "host" (instance
        (export "memory" (memory $mem "memory"))
        (export "create-tcp" (func $create-tcp))
        (export "create-udp" (func $create-udp))
        (export "drop-tcp" (func $drop-tcp))
        (export "drop-udp" (func $drop-udp))))))
      (func (export "fill-tcp") (result (tuple u32 u32))
        (canon lift (core func $i "fill-tcp") (memory (core memory $mem "memory"))))
      (func (export "fill-udp") (result (tuple u32 u32))
        (canon lift (core func $i "fill-udp") (memory (core memory $mem "memory"))))
      (func (export "drop-last") (param "which" u32)
        (canon lift (core func $i "drop-last"))))"#;

    struct Guest {
        store: Store<HostState>,
        instance: Instance,
        _engine: HostEngine,
    }

    impl Guest {
        async fn new(state: HostState) -> Self {
            let engine = HostEngine::new().unwrap();
            let bytes = wat::parse_str(GUEST).unwrap();
            let component = Component::from_binary(engine.engine(), &bytes).unwrap();
            let mut store = guest_store(engine.engine(), state);
            store.set_epoch_deadline(u64::MAX / 2);
            let instance = engine
                .linker()
                .instantiate_async(&mut store, &component)
                .await
                .unwrap();
            Self {
                store,
                instance,
                _engine: engine,
            }
        }

        /// How many sockets the guest got, and the code of the refusal.
        async fn fill(&mut self, export: &str) -> (u32, u32) {
            let f = self
                .instance
                .get_typed_func::<(), ((u32, u32),)>(&mut self.store, export)
                .unwrap();
            let (got,) = f.call_async(&mut self.store, ()).await.unwrap();
            f.post_return_async(&mut self.store).await.unwrap();
            got
        }

        async fn drop_last(&mut self, which: u32) {
            let f = self
                .instance
                .get_typed_func::<(u32,), ()>(&mut self.store, "drop-last")
                .unwrap();
            f.call_async(&mut self.store, (which,)).await.unwrap();
            f.post_return_async(&mut self.store).await.unwrap();
        }
    }

    fn state(net: NetRules, ctx: Option<CapabilityContext>) -> HostState {
        let grants = WasiGrants {
            net,
            ..WasiGrants::default()
        };
        HostState::with_capabilities(
            id(),
            Tier::Networked,
            ResourceLimits::default(),
            &grants,
            ctx,
            None,
        )
        .unwrap()
    }

    fn id() -> PluginId {
        "aabbccddeeff00112233445566778899/sockets@0.1.0"
            .parse()
            .unwrap()
    }

    #[tokio::test]
    async fn without_a_network_grant_no_socket_is_opened() {
        let lan = NetRules {
            lan: true,
            ..NetRules::default()
        };
        // This broker knows no grant, so the rules rest on one that was withdrawn.
        let broker = CapabilityContext::new(Arc::new(Broker::new(BrokerPolicy::default())));
        for state in [
            HostState::new(id(), Tier::Pure),
            state(NetRules::default(), None),
            state(lan, Some(broker)),
        ] {
            let mut guest = Guest::new(state).await;
            assert_eq!(guest.fill("fill-tcp").await, (0, ACCESS_DENIED));
            assert_eq!(guest.fill("fill-udp").await, (0, ACCESS_DENIED));
        }
    }

    #[tokio::test]
    async fn an_instance_has_a_bounded_number_of_sockets() {
        let max = MAX_OPEN_SOCKETS as u32;
        let net = NetRules {
            lan: true,
            ..NetRules::default()
        };
        let mut guest = Guest::new(state(net, None)).await;
        assert_eq!(guest.fill("fill-tcp").await, (max, NEW_SOCKET_LIMIT));
        // Both kinds share the limit, and a dropped socket makes room for one.
        assert_eq!(guest.fill("fill-udp").await, (0, NEW_SOCKET_LIMIT));
        guest.drop_last(0).await;
        assert_eq!(guest.fill("fill-udp").await, (1, NEW_SOCKET_LIMIT));
        guest.drop_last(1).await;
        assert_eq!(guest.fill("fill-tcp").await, (1, NEW_SOCKET_LIMIT));
    }
}
