//! Extra figures for the administrator's dashboard, in four groups that load independently:
//! mail health, abuse and spam, users and storage, and operations. Everything is read from
//! what the server already records; nothing here changes anything.

use axum::{Json, extract::State};
use serde_json::{Value, json};

use super::{JsonResult, Session};
use crate::{app::AppState, error::ApiError, util::now};

const DAY: i64 = 86_400;

type Rows2 = Vec<(String, i64)>;

fn pairs(rows: Rows2, key: &str) -> Vec<Value> {
    rows.into_iter().map(|(name, count)| json!({ key: name, "count": count })).collect()
}

/// The value at `percent` (0..=100) of an ascending list.
fn percentile(sorted: &[i64], percent: usize) -> Option<i64> {
    if sorted.is_empty() {
        return None;
    }
    Some(sorted[((sorted.len() - 1) * percent).div_ceil(100)])
}

/// Does the incoming mail authenticate, does ours get through, how long does it take, and is it encrypted.
pub async fn mail_health(State(state): State<AppState>, session: Session) -> JsonResult<Value> {
    session.require_super()?;
    let db = &state.db;
    let (week_day, week_ts, hour) = (now().div_euclid(DAY) - 6, now() - 7 * DAY, now().div_euclid(3600) - 1);

    // Authentication of incoming mail, as measured for the DMARC reports.
    let auth: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(count), 0),
                COALESCE(SUM(CASE WHEN spf = 'pass' THEN count END), 0),
                COALESCE(SUM(CASE WHEN dkim = 'pass' THEN count END), 0),
                COALESCE(SUM(CASE WHEN spf = 'pass' OR dkim = 'pass' THEN count END), 0),
                COALESCE(SUM(CASE WHEN disposition = 'reject' THEN count END), 0),
                COALESCE(SUM(CASE WHEN disposition = 'quarantine' THEN count END), 0)
         FROM dmarc_observations WHERE day >= ?",
    )
    .bind(week_day)
    .fetch_one(db)
    .await?;
    let failing: Rows2 = sqlx::query_as(
        "SELECT domain, SUM(count) AS c FROM dmarc_observations WHERE day >= ? AND spf != 'pass' AND dkim != 'pass'
         GROUP BY domain ORDER BY c DESC LIMIT 5",
    )
    .bind(week_day)
    .fetch_all(db)
    .await?;

    // Outgoing mail: bounce rate per sending domain, and accounts close to their hourly limit.
    let domains: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT substr(sender, instr(sender, '@') + 1) AS d,
                COALESCE(SUM(status = 'delivered'), 0), COALESCE(SUM(status IN ('bounced', 'rejected')), 0)
         FROM delivery_log WHERE direction = 'outbound' AND ts >= ? AND instr(sender, '@') > 0
         GROUP BY d HAVING SUM(status IN ('delivered', 'bounced', 'rejected')) > 0
         ORDER BY 3 DESC, 2 DESC LIMIT 5",
    )
    .bind(week_ts)
    .fetch_all(db)
    .await?;
    let near_limit: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT a.email, COALESCE(a.max_messages_per_hour, ?1) AS lim, SUM(o.messages) AS sent
         FROM outbound_stats o JOIN accounts a ON a.id = o.account_id WHERE o.bucket >= ?2
         GROUP BY a.id HAVING lim > 0 AND sent * 5 >= lim * 4 ORDER BY sent * 1.0 / lim DESC LIMIT 5",
    )
    .bind(state.rt().outbound_max_messages_per_hour)
    .bind(hour)
    .fetch_all(db)
    .await?;

    // Delivery speed and the oldest message still waiting.
    let mut delays: Vec<i64> = sqlx::query_scalar(
        "SELECT delay FROM delivery_log WHERE direction = 'outbound' AND status = 'delivered' AND delay IS NOT NULL AND ts >= ?
         ORDER BY ts DESC LIMIT 5000",
    )
    .bind(now() - DAY)
    .fetch_all(db)
    .await?;
    delays.sort_unstable();
    let oldest: Option<i64> = sqlx::query_scalar("SELECT MIN(created_at) FROM queue").fetch_one(db).await?;
    let reasons: Rows2 = sqlx::query_as(
        "SELECT substr(last_error, 1, 90) AS reason, COUNT(*) FROM queue WHERE attempts > 0 AND last_error IS NOT NULL AND last_error != ''
         GROUP BY reason ORDER BY 2 DESC LIMIT 3",
    )
    .fetch_all(db)
    .await?;

    // Encryption of outgoing connections (the TLS-RPT counters), and what other servers report about us.
    let tls: (i64, i64) = sqlx::query_as("SELECT COALESCE(SUM(CASE WHEN result_type = 'success' THEN count END), 0), COALESCE(SUM(count), 0) FROM tls_rpt_results WHERE day >= ?")
        .bind(week_day)
        .fetch_one(db)
        .await?;
    let tls_failing: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT domain, result_type, SUM(count) AS c FROM tls_rpt_results WHERE day >= ? AND result_type != 'success'
         GROUP BY domain, result_type ORDER BY c DESC LIMIT 5",
    )
    .bind(week_day)
    .fetch_all(db)
    .await?;
    let reported: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT policy_type, COALESCE(SUM(successes), 0), COALESCE(SUM(failures), 0) FROM tls_reports WHERE date_end >= ? GROUP BY policy_type ORDER BY 1",
    )
    .bind(now() - 30 * DAY)
    .fetch_all(db)
    .await?;

    Ok(Json(json!({
        "auth": { "total": auth.0, "spf": auth.1, "dkim": auth.2, "aligned": auth.3, "rejected": auth.4, "quarantined": auth.5, "failing": pairs(failing, "domain") },
        "outbound": {
            "domains": domains.into_iter().map(|(domain, delivered, bounced)| json!({ "domain": domain, "delivered": delivered, "bounced": bounced })).collect::<Vec<_>>(),
            "near_limit": near_limit.into_iter().map(|(email, limit, sent)| json!({ "email": email, "limit": limit, "sent": sent })).collect::<Vec<_>>(),
        },
        "latency": {
            "samples": delays.len(),
            "median": percentile(&delays, 50),
            "p95": percentile(&delays, 95),
            "oldest_queued": oldest,
            "deferred_reasons": pairs(reasons, "reason"),
        },
        "tls": {
            "ok": tls.0,
            "total": tls.1,
            "failing": tls_failing.into_iter().map(|(domain, kind, count)| json!({ "domain": domain, "kind": kind, "count": count })).collect::<Vec<_>>(),
            "reported": reported.into_iter().map(|(policy, ok, failed)| json!({ "policy": policy, "successes": ok, "failures": failed })).collect::<Vec<_>>(),
        },
    })))
}

/// How the spam filter is learning, who is being attacked, and what the filters in front of SMTP stopped.
pub async fn abuse(State(state): State<AppState>, session: Session) -> JsonResult<Value> {
    session.require_super()?;
    let db = &state.db;
    let first_day = now().div_euclid(DAY) - 13;

    let learned: Vec<(i64, i64, i64)> = sqlx::query_as(
        "SELECT learned_at / 86400 AS d, COALESCE(SUM(spam = 1), 0), COALESCE(SUM(spam = 0), 0) FROM bayes_learned WHERE learned_at >= ? GROUP BY d ORDER BY d",
    )
    .bind(first_day * DAY)
    .fetch_all(db)
    .await?;
    let feedback: Vec<(i64, String, i64)> = sqlx::query_as("SELECT day, outcome, count FROM spam_feedback WHERE day >= ? ORDER BY day").bind(first_day).fetch_all(db).await?;
    let learners: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT account_id) FROM bayes_learned").fetch_one(db).await?;
    let reports: Rows2 = sqlx::query_as("SELECT feedback_type, COALESCE(SUM(incidents), 0) FROM feedback_reports WHERE received_at >= ? GROUP BY 1 ORDER BY 2 DESC")
        .bind(now() - 30 * DAY)
        .fetch_all(db)
        .await?;

    let attacked: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT actor, COUNT(*) AS failures, COUNT(DISTINCT ip) FROM audit_log
         WHERE ts >= ? AND action IN ('login.failed', 'login.second_factor_failed') AND actor != ''
         GROUP BY actor ORDER BY failures DESC LIMIT 5",
    )
    .bind(now() - DAY)
    .fetch_all(db)
    .await?;
    let unknown: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE ts >= ? AND action IN ('login.failed', 'login.passkey_failed') AND actor = ''")
        .bind(now() - DAY)
        .fetch_one(db)
        .await?;

    let greylist: (i64, i64) = sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(passed != 0), 0) FROM greylist WHERE last_seen >= ?")
        .bind(now() - 7 * DAY)
        .fetch_one(db)
        .await?;
    let rules: (i64, i64) = sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(hits), 0) FROM ip_rules WHERE list = 'blacklist'").fetch_one(db).await?;
    let top_rules: Vec<(String, i64, String)> = sqlx::query_as("SELECT network, hits, source FROM ip_rules WHERE list = 'blacklist' AND hits > 0 ORDER BY hits DESC LIMIT 3")
        .fetch_all(db)
        .await?;
    let blocked_senders: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blocked_senders").fetch_one(db).await?;

    Ok(Json(json!({
        "learning": {
            "first_day": first_day,
            "days": learned.into_iter().map(|(day, spam, ham)| json!({ "day": day, "spam": spam, "ham": ham })).collect::<Vec<_>>(),
            "learners": learners,
            "feedback": feedback.into_iter().map(|(day, outcome, count)| json!({ "day": day, "outcome": outcome, "count": count })).collect::<Vec<_>>(),
            "reports": pairs(reports, "type"),
        },
        "attacked": {
            "accounts": attacked.into_iter().map(|(email, failures, addresses)| json!({ "email": email, "failures": failures, "addresses": addresses })).collect::<Vec<_>>(),
            "unknown_user": unknown,
        },
        "filters": {
            "greylisted": greylist.0,
            "greylist_passed": greylist.1,
            "blacklist_rules": rules.0,
            "blacklist_hits": rules.1,
            "top_rules": top_rules.into_iter().map(|(network, hits, source)| json!({ "network": network, "hits": hits, "source": source })).collect::<Vec<_>>(),
            "blocked_senders": blocked_senders,
        },
    })))
}

/// The browser family in a User-Agent header, for the client mix.
fn browser(agent: &str) -> &'static str {
    if agent.contains("Edg/") || agent.contains("EdgA/") {
        "Edge"
    } else if agent.contains("Firefox/") || agent.contains("FxiOS/") {
        "Firefox"
    } else if agent.contains("Chrome/") || agent.contains("CriOS/") {
        "Chrome"
    } else if agent.contains("Safari/") {
        "Safari"
    } else {
        "Other"
    }
}

/// Who fills the disks, who is signing in, with what, and how well accounts are protected.
pub async fn users(State(state): State<AppState>, session: Session) -> JsonResult<Value> {
    session.require_super()?;
    let db = &state.db;

    let largest: Vec<(String, i64, i64)> = sqlx::query_as("SELECT email, used_bytes, quota_bytes FROM accounts WHERE system = 0 ORDER BY used_bytes DESC LIMIT 5").fetch_all(db).await?;
    let near_quota: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT email, used_bytes, quota_bytes FROM accounts WHERE system = 0 AND quota_bytes > 0 AND used_bytes * 5 >= quota_bytes * 4
         ORDER BY used_bytes * 1.0 / quota_bytes DESC LIMIT 5",
    )
    .fetch_all(db)
    .await?;
    let near_quota_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE system = 0 AND quota_bytes > 0 AND used_bytes * 5 >= quota_bytes * 4").fetch_one(db).await?;

    // Distinct people seen: browser or OAuth sign-ins from the audit log, and mail programs by their app passwords.
    let mut active = Vec::new();
    for days in [1, 7, 30] {
        let since = now() - days * DAY;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM (
               SELECT actor FROM audit_log WHERE action = 'login.success' AND ts >= ?1
               UNION SELECT a.email FROM app_passwords p JOIN accounts a ON a.id = p.account_id WHERE p.last_used_at >= ?1)",
        )
        .bind(since)
        .fetch_one(db)
        .await?;
        active.push(count);
    }
    let since_week = now() - 7 * DAY;
    let web: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT actor) FROM audit_log WHERE action = 'login.success' AND ts >= ?").bind(since_week).fetch_one(db).await?;
    let programs: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT account_id) FROM app_passwords WHERE last_used_at >= ?").bind(since_week).fetch_one(db).await?;

    let agents: Vec<String> = sqlx::query_scalar("SELECT user_agent FROM sessions WHERE expires_at > ? LIMIT 5000").bind(now()).fetch_all(db).await?;
    let mut families: Vec<(&str, i64)> = Vec::new();
    let mut mobile = 0;
    for agent in &agents {
        let family = browser(agent);
        match families.iter_mut().find(|(name, _)| *name == family) {
            Some((_, count)) => *count += 1,
            None => families.push((family, 1)),
        }
        if ["Mobile", "Android", "iPhone", "iPad"].iter().any(|word| agent.contains(word)) {
            mobile += 1;
        }
    }
    families.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    let scopes: Vec<String> = sqlx::query_scalar("SELECT scopes FROM app_passwords").fetch_all(db).await?;
    let scope_count = |name: &str| scopes.iter().filter(|list| list.split(',').any(|s| s.trim() == name)).count();
    let with_apps: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT account_id) FROM app_passwords").fetch_one(db).await?;

    let protection: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*),
                COALESCE(SUM(EXISTS (SELECT 1 FROM totp_secrets t WHERE t.account_id = a.id AND t.enabled = 1)), 0),
                COALESCE(SUM(EXISTS (SELECT 1 FROM passkeys p WHERE p.account_id = a.id)), 0),
                COALESCE(SUM(EXISTS (SELECT 1 FROM totp_secrets t WHERE t.account_id = a.id AND t.enabled = 1) OR EXISTS (SELECT 1 FROM passkeys p WHERE p.account_id = a.id)), 0)
         FROM accounts a WHERE a.system = 0 AND a.enabled = 1",
    )
    .fetch_one(db)
    .await?;
    let recovery: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT account_id) FROM recovery_codes WHERE used_at IS NULL").fetch_one(db).await?;

    let usage = |rows: Vec<(String, i64, i64)>| rows.into_iter().map(|(email, used, quota)| json!({ "email": email, "used": used, "quota": quota })).collect::<Vec<_>>();
    Ok(Json(json!({
        "storage": { "largest": usage(largest), "near_quota": usage(near_quota), "near_quota_count": near_quota_count },
        "active": { "day": active[0], "week": active[1], "month": active[2], "web_week": web, "programs_week": programs },
        "clients": {
            "sessions": agents.len(),
            "browsers": families.into_iter().map(|(name, count)| json!({ "name": name, "count": count })).collect::<Vec<_>>(),
            "mobile": mobile,
            "app_passwords": scopes.len(),
            "accounts_with_app_passwords": with_apps,
            "scopes": { "mail": scope_count("mail"), "dav": scope_count("dav"), "jmap": scope_count("jmap") },
        },
        "protection": { "accounts": protection.0, "totp": protection.1, "passkeys": protection.2, "any": protection.3, "recovery_codes": recovery },
    })))
}

/// The host of a webhook address; the rest of it may hold a token.
fn host_of(url: &str) -> String {
    reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_owned)).unwrap_or_else(|| "?".into())
}

/// Backups, DKIM keys, notification delivery and the use of calendars and contacts.
pub async fn operations(State(state): State<AppState>, session: Session) -> Result<Json<Value>, ApiError> {
    session.require_super()?;
    let db = &state.db;

    let last: Option<(String, i64, Option<i64>, i64)> =
        sqlx::query_as("SELECT status, started_at, finished_at, bytes_copied FROM backup_runs ORDER BY started_at DESC LIMIT 1").fetch_optional(db).await?;
    let last_ok: Option<i64> = sqlx::query_scalar("SELECT MAX(finished_at) FROM backup_runs WHERE status = 'ok'").fetch_one(db).await?;
    let failed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backup_runs WHERE status = 'failed' AND started_at >= ?").bind(now() - 7 * DAY).fetch_one(db).await?;

    let domains: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM domains").fetch_one(db).await?;
    let unsigned: Vec<String> = sqlx::query_scalar("SELECT name FROM domains d WHERE NOT EXISTS (SELECT 1 FROM dkim_keys k WHERE k.domain_id = d.id AND k.active = 1) ORDER BY name").fetch_all(db).await?;
    let old_keys: Vec<String> = sqlx::query_scalar(
        "SELECT d.name FROM dkim_keys k JOIN domains d ON d.id = k.domain_id WHERE k.active = 1 AND k.created_at < ? ORDER BY k.created_at LIMIT 5",
    )
    .bind(now() - 365 * DAY)
    .fetch_all(db)
    .await?;

    let hooks: Vec<(String, String, Option<i64>)> = sqlx::query_as("SELECT url, last_status, last_at FROM webhooks WHERE enabled = 1").fetch_all(db).await?;
    let failing: Vec<Value> = hooks
        .iter()
        .filter(|(_, status, _)| !status.is_empty() && !status.starts_with('2'))
        .take(5)
        .map(|(url, status, at)| json!({ "host": host_of(url), "status": status.chars().take(60).collect::<String>(), "at": at }))
        .collect();
    let failing_count = hooks.iter().filter(|(_, status, _)| !status.is_empty() && !status.starts_with('2')).count();
    let push: (i64, i64, i64) = sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(verified = 1), 0), COALESCE(SUM(expires < ?), 0) FROM push_subscriptions").bind(now()).fetch_one(db).await?;

    let first_day = now().div_euclid(DAY) - 13;
    let (calendars, events, tasks, shares, contacts, books): (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM calendars),
                (SELECT COUNT(*) FROM calendar_objects WHERE component = 'VEVENT'),
                (SELECT COUNT(*) FROM calendar_objects WHERE component = 'VTODO'),
                (SELECT COUNT(*) FROM calendar_shares),
                (SELECT COUNT(*) FROM contacts),
                (SELECT COUNT(*) FROM addressbooks)",
    )
    .fetch_one(db)
    .await?;
    let using: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(DISTINCT c.account_id) FROM calendars c JOIN calendar_objects o ON o.calendar_id = c.id),
                (SELECT COUNT(DISTINCT account_id) FROM contacts)",
    )
    .fetch_one(db)
    .await?;
    let changed: Vec<(i64, i64)> = sqlx::query_as("SELECT changed_at / 86400 AS d, COUNT(*) FROM calendar_objects WHERE changed_at >= ? GROUP BY d ORDER BY d").bind(first_day * DAY).fetch_all(db).await?;
    let added: Vec<(i64, i64)> = sqlx::query_as("SELECT created_at / 86400 AS d, COUNT(*) FROM contacts WHERE created_at >= ? GROUP BY d ORDER BY d").bind(first_day * DAY).fetch_all(db).await?;

    Ok(Json(json!({
        "backup": {
            "last": last.map(|(status, started, finished, bytes)| json!({ "status": status, "started_at": started, "finished_at": finished, "bytes": bytes })),
            "last_ok": last_ok,
            "failed_week": failed,
        },
        "dkim": { "domains": domains, "unsigned": unsigned.iter().take(5).collect::<Vec<_>>(), "unsigned_count": unsigned.len(), "old_keys": old_keys },
        "notifications": {
            "webhooks": hooks.len(),
            "failing_count": failing_count,
            "failing": failing,
            "push": push.0, "push_verified": push.1, "push_expired": push.2,
        },
        "groupware": {
            "calendars": calendars, "events": events, "tasks": tasks, "shares": shares, "contacts": contacts, "address_books": books,
            "accounts_with_events": using.0, "accounts_with_contacts": using.1,
            "first_day": first_day,
            "calendar_changed": changed.into_iter().map(|(day, count)| json!({ "day": day, "count": count })).collect::<Vec<_>>(),
            "contacts_added": added.into_iter().map(|(day, count)| json!({ "day": day, "count": count })).collect::<Vec<_>>(),
        },
    })))
}
