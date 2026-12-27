//! Thin, typed wrappers around the DNS resolver.

use std::net::IpAddr;

use mail_auth::{IpLookupStrategy, MessageAuthenticator, NoCache};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    #[error("no such record")]
    NotFound,
    #[error("lookup failed: {0}")]
    Temporary(String),
}

/// A resolver using the system's name servers, each listed once. With more than one server,
/// hickory gives up on the TCP retry of a truncated UDP answer, so large DNSKEY sets (such as
/// protonmail.ch's) would fail DNSSEC validation: a validating resolver asks over TCP only.
pub fn system_resolver(validate: bool) -> Result<hickory_resolver::TokioResolver, String> {
    let (config, options) = hickory_resolver::system_conf::read_system_conf().map_err(|e| e.to_string())?;
    let (domain, search, servers) = config.into_parts();
    let mut unique: Vec<hickory_resolver::config::NameServerConfig> = Vec::new();
    for mut server in servers {
        if validate {
            server.connections = vec![hickory_resolver::config::ConnectionConfig::tcp()];
        }
        if !unique.iter().any(|seen| seen.ip == server.ip) {
            unique.push(server);
        }
    }
    let config = hickory_resolver::config::ResolverConfig::from_parts(domain, search, unique);
    let mut builder = hickory_resolver::TokioResolver::builder_with_config(config, Default::default());
    *builder.options_mut() = options;
    builder.options_mut().validate = validate;
    builder.build().map_err(|e| e.to_string())
}

/// Resolvers that see the internet's view of DNS, for looking up this server's own name. By
/// default every resolver answers from `/etc/hosts` first, public name servers or not, and
/// Docker lists a container's own hostname there with its internal address: these never read
/// it. DNS over TLS comes first, plain DNS to the same service helps where port 853 is blocked,
/// and the system's name servers where both are.
pub fn public_resolvers() -> Vec<MessageAuthenticator> {
    use hickory_resolver::config::{CLOUDFLARE, ResolverConfig, ResolverOpts};
    let mut configs = vec![
        (ResolverConfig::tls(&CLOUDFLARE), ResolverOpts::default()),
        (ResolverConfig::udp_and_tcp(&CLOUDFLARE), ResolverOpts::default()),
    ];
    match hickory_resolver::system_conf::read_system_conf() {
        Ok(system) => configs.push(system),
        Err(err) => tracing::debug!(%err, "system DNS configuration unavailable"),
    }
    configs
        .into_iter()
        .filter_map(|(config, options)| {
            MessageAuthenticator::new(config, without_hosts_file(options))
                .inspect_err(|err| tracing::debug!(%err, "public DNS resolver unavailable"))
                .ok()
        })
        .collect()
}

fn without_hosts_file(mut options: hickory_resolver::config::ResolverOpts) -> hickory_resolver::config::ResolverOpts {
    options.use_hosts_file = hickory_resolver::config::ResolveHosts::Never;
    options
}

fn map_err(err: mail_auth::Error) -> DnsError {
    match err {
        mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(_)) => DnsError::NotFound,
        other => DnsError::Temporary(other.to_string()),
    }
}

/// MX hosts ordered by preference. An empty list means the domain publishes no MX records.
pub async fn mx(resolver: &MessageAuthenticator, domain: &str) -> Result<Vec<(u16, String)>, DnsError> {
    Ok(mail_exchangers(resolver, domain).await?.unwrap_or_default())
}

/// [`mx`], telling also whether the domain exists at all: `None` when it does not (NXDOMAIN).
/// Hosts of equal preference come in random order, so that senders spread over them
/// (RFC 5321 5.1).
pub async fn mail_exchangers(resolver: &MessageAuthenticator, domain: &str) -> Result<Option<Vec<(u16, String)>>, DnsError> {
    let records = match resolver.mx_lookup(domain, None::<&NoCache>).await {
        Ok(records) => records,
        Err(mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(code))) if u16::from(code) == NXDOMAIN => return Ok(None),
        Err(err) => {
            return match map_err(err) {
                DnsError::NotFound => Ok(Some(Vec::new())),
                other => Err(other),
            };
        }
    };
    let mut hosts = Vec::new();
    for record in records.records.iter() {
        for exchange in record.exchanges.iter() {
            hosts.push((record.preference, exchange.trim_end_matches('.').to_ascii_lowercase()));
        }
    }
    rand::seq::SliceRandom::shuffle(hosts.as_mut_slice(), &mut rand::thread_rng());
    hosts.sort_by_key(|(preference, _)| *preference);
    Ok(Some(hosts))
}

/// The DNS response code for a name that does not exist.
const NXDOMAIN: u16 = 3;

pub async fn ips(resolver: &MessageAuthenticator, host: &str) -> Result<Vec<IpAddr>, DnsError> {
    resolver
        .ip_lookup(
            host,
            IpLookupStrategy::Ipv4thenIpv6,
            8,
            None::<&NoCache>,
            None::<&NoCache>,
        )
        .await
        .map_err(map_err)
}

/// Every address of `host`, IPv4 and IPv6 alike. [`ips`] stops at the IPv4 addresses when there
/// are any; a server that sends over both needs both checked.
pub async fn all_ips(resolver: &MessageAuthenticator, host: &str) -> Result<Vec<IpAddr>, DnsError> {
    let lookup = |strategy| {
        resolver.ip_lookup(host, strategy, 8, None::<&NoCache>, None::<&NoCache>)
    };
    let (v4, v6) = tokio::join!(lookup(IpLookupStrategy::Ipv4Only), lookup(IpLookupStrategy::Ipv6Only));
    match (v4.map_err(map_err), v6.map_err(map_err)) {
        (Err(DnsError::Temporary(e)), _) | (_, Err(DnsError::Temporary(e))) => Err(DnsError::Temporary(e)),
        (v4, v6) => Ok(v4.unwrap_or_default().into_iter().chain(v6.unwrap_or_default()).collect()),
    }
}

pub async fn ptr(resolver: &MessageAuthenticator, ip: IpAddr) -> Result<Vec<String>, DnsError> {
    let records = resolver.ptr_lookup(ip, None::<&NoCache>).await.map_err(map_err)?;
    Ok(records.records.iter().map(|name| name.trim_end_matches('.').to_ascii_lowercase()).collect())
}

/// All TXT strings published at `name`, each record's character-strings concatenated.
/// TLSA records as `usage selector matching hex`, as they are usually written.
pub async fn tlsa(resolver: &MessageAuthenticator, name: &str) -> Result<Vec<String>, DnsError> {
    let _ = resolver;
    let system = system_resolver(false).map_err(DnsError::Temporary)?;
    match system.lookup(format!("{}.", name.trim_end_matches('.')), hickory_resolver::proto::rr::RecordType::TLSA).await {
        Ok(lookup) => Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                hickory_resolver::proto::rr::RData::TLSA(tlsa) => Some(format!("{} {} {} {}", u8::from(tlsa.cert_usage), u8::from(tlsa.selector), u8::from(tlsa.matching), tlsa.cert_data.iter().map(|b| format!("{b:02x}")).collect::<String>())),
                _ => None,
            })
            .collect()),
        Err(err) if err.to_string().to_ascii_lowercase().contains("no record") => Ok(Vec::new()),
        Err(err) => Err(DnsError::Temporary(err.to_string())),
    }
}

/// SRV records as `priority weight port target`, the target lowercased without the final dot.
pub async fn srv(resolver: &MessageAuthenticator, name: &str) -> Result<Vec<String>, DnsError> {
    let lookup = resolver
        .resolver()
        .lookup(format!("{}.", name.trim_end_matches('.')), hickory_resolver::proto::rr::RecordType::SRV)
        .await
        .map_err(|e| if e.is_no_records_found() { DnsError::NotFound } else { DnsError::Temporary(e.to_string()) })?;
    Ok(lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            hickory_resolver::proto::rr::RData::SRV(srv) => {
                Some(format!("{} {} {} {}", srv.priority, srv.weight, srv.port, srv.target.to_ascii().trim_end_matches('.').to_ascii_lowercase()))
            }
            _ => None,
        })
        .collect())
}

pub async fn txt(resolver: &MessageAuthenticator, name: &str) -> Result<Vec<String>, DnsError> {
    let lookup = resolver
        .resolver()
        .txt_lookup(format!("{}.", name.trim_end_matches('.')))
        .await
        .map_err(|e| if e.is_no_records_found() { DnsError::NotFound } else { DnsError::Temporary(e.to_string()) })?;
    Ok(lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            hickory_resolver::proto::rr::RData::TXT(txt) => Some(
                txt.txt_data.iter().map(|part| String::from_utf8_lossy(part).into_owned()).collect::<Vec<_>>().concat(),
            ),
            _ => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_resolvers_do_not_read_the_hosts_file() {
        use hickory_resolver::config::{ResolveHosts, ResolverOpts};
        // The default reads it, also for resolvers with public name servers.
        assert_ne!(ResolverOpts::default().use_hosts_file, ResolveHosts::Never);
        assert_eq!(without_hosts_file(ResolverOpts::default()).use_hosts_file, ResolveHosts::Never);
        assert!(public_resolvers().iter().all(|r| r.resolver().options().use_hosts_file == ResolveHosts::Never));
    }

    /// In a container started with `--hostname one.one.one.one`, where `/etc/hosts` gives that
    /// name an internal address: `cargo test --lib dns:: -- --ignored`.
    #[tokio::test]
    #[ignore = "needs the internet and a hosts file entry"]
    async fn the_servers_own_name_resolves_to_its_public_addresses() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let expected: Vec<IpAddr> = vec!["1.1.1.1".parse().unwrap(), "2606:4700:4700::1111".parse().unwrap()];
        for resolver in public_resolvers() {
            let found = all_ips(&resolver, "one.one.one.one").await.unwrap();
            assert!(expected.iter().all(|ip| found.contains(ip)), "{found:?}");
        }
    }
}
