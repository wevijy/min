//! Поиск собственного link-local адреса + ifindex для заданного `ifname`.
//!
//! Под капотом — crate `if-addrs` (cross-platform обёртка над `getifaddrs(3)` на POSIX
//! и `GetAdaptersAddresses` на Windows). Это семантически то же что делает python-rns
//! (`RNS/Interfaces/util/netinfo.py` форкнутая копия `netifaces`), только без unsafe FFI
//! в нашем коде.

use std::io;
use std::net::Ipv6Addr;

use if_addrs::{get_if_addrs, IfAddr};

/// Найти первый `fe80::*` адрес и ifindex для интерфейса `ifname`.
///
/// Зеркало алгоритма `AutoInterface.__init__` (строки 232-245 reference RNS):
/// итерируем AF_INET6 адреса, берём первый starts_with("fe80:"). Если ни одного нет —
/// ошибка `NotFound`.
pub fn find_link_local(ifname: &str) -> io::Result<(Ipv6Addr, u32)> {
    let interfaces = get_if_addrs()?;
    for iface in interfaces {
        if iface.name != ifname {
            continue;
        }
        let IfAddr::V6(v6) = iface.addr else {
            continue;
        };
        if !v6.is_link_local() {
            continue;
        }
        let idx = iface.index.ok_or_else(|| {
            io::Error::other(format!("interface {ifname} has link-local but no ifindex"))
        })?;
        return Ok((v6.ip, idx));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no link-local IPv6 address found on interface {ifname}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `lo` (Linux) / `lo0` (macOS) обычно не имеют fe80::* — это loopback. Тест
    /// проверяет что мы корректно возвращаем NotFound, а не panic'аем.
    #[test]
    fn no_link_local_on_loopback_or_missing_iface() {
        // `lo`/`lo0`: только `::1`/`127.0.0.1`, нет fe80::*.
        let err = find_link_local("lo").or_else(|_| find_link_local("lo0"));
        assert!(err.is_err());

        // Несуществующий iface.
        let err = find_link_local("definitely_not_real_iface_zzz9").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
