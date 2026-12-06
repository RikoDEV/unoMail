import { Alert, Box, Card, CardContent, Skeleton, Typography } from '@mui/material';
import { type ReactNode, useEffect } from 'react';
import { formatBytes, get } from '../lib/api';
import { useLoad } from './common';
import { t } from '../i18n';

// Four groups of figures under the dashboard's charts. Each group loads on its own, shows
// placeholders while it does, and refreshes once a minute.

const REFRESH_MS = 60_000;

interface Named { count: number }
interface MailHealth {
  auth: { total: number; spf: number; dkim: number; aligned: number; rejected: number; quarantined: number; failing: (Named & { domain: string })[] };
  outbound: { domains: { domain: string; delivered: number; bounced: number }[]; near_limit: { email: string; limit: number; sent: number }[] };
  latency: { samples: number; median: number | null; p95: number | null; oldest_queued: number | null; deferred_reasons: (Named & { reason: string })[] };
  tls: { ok: number; total: number; failing: (Named & { domain: string; kind: string })[]; reported: { policy: string; successes: number; failures: number }[] };
}
interface Abuse {
  learning: { first_day: number; days: { day: number; spam: number; ham: number }[]; learners: number; feedback: { day: number; outcome: string; count: number }[]; reports: (Named & { type: string })[] };
  attacked: { accounts: { email: string; failures: number; addresses: number }[]; unknown_user: number };
  filters: { greylisted: number; greylist_passed: number; blacklist_rules: number; blacklist_hits: number; top_rules: { network: string; hits: number; source: string }[]; blocked_senders: number };
}
interface Usage { email: string; used: number; quota: number }
interface Users {
  storage: { largest: Usage[]; near_quota: Usage[]; near_quota_count: number };
  active: { day: number; week: number; month: number; web_week: number; programs_week: number };
  clients: { sessions: number; browsers: (Named & { name: string })[]; mobile: number; app_passwords: number; accounts_with_app_passwords: number; scopes: { mail: number; dav: number; jmap: number } };
  protection: { accounts: number; totp: number; passkeys: number; any: number; recovery_codes: number };
}
interface Operations {
  backup: { last: { status: string; started_at: number; finished_at: number | null; bytes: number } | null; last_ok: number | null; failed_week: number };
  dkim: { domains: number; unsigned: string[]; unsigned_count: number; old_keys: string[] };
  notifications: { webhooks: number; failing_count: number; failing: { host: string; status: string; at: number | null }[]; push: number; push_verified: number; push_expired: number };
  groupware: { calendars: number; events: number; tasks: number; shares: number; contacts: number; address_books: number; accounts_with_events: number; accounts_with_contacts: number; first_day: number; calendar_changed: { day: number; count: number }[]; contacts_added: { day: number; count: number }[] };
}

const percent = (part: number, whole: number) => (whole > 0 ? `${Math.round((part * 100) / whole)}%` : '–');

/** A span of seconds as one short figure: 45 s, 12 min, 3 h, 2 d. */
function span(seconds: number): string {
  if (seconds < 90) return `${Math.max(0, Math.round(seconds))} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 129_600) return `${Math.round(seconds / 3600)} h`;
  return `${Math.round(seconds / 86_400)} d`;
}

interface Row { label: string; value: string }

/** One figure with a few lines of detail. Without data it shows placeholders of the same size. */
function InsightCard({ title, value, hint, rows, data }: { title: string; value?: string | number; hint?: ReactNode; rows?: Row[]; data: unknown }) {
  const loading = !data;
  return (
    <Card variant="outlined" sx={{ minWidth: 0, height: '100%' }} aria-busy={loading}>
      <CardContent sx={{ p: { xs: 1.5, sm: 2 }, '&:last-child': { pb: { xs: 1.5, sm: 2 } }, height: '100%', display: 'flex', flexDirection: 'column' }}>
        <Typography variant="body2" noWrap sx={{ color: 'text.secondary' }} title={title}>{title}</Typography>
        {loading ? (
          <>
            <Skeleton variant="text" width={90} sx={{ fontSize: '2.125rem' }} />
            <Skeleton variant="text" width="80%" />
            {[0, 1, 2].map((row) => <Skeleton key={row} variant="text" />)}
          </>
        ) : (
          <>
            <Typography variant="h4" component="div" noWrap sx={{ fontSize: { xs: '1.375rem', sm: '2.125rem' } }}>{value ?? '–'}</Typography>
            {hint && <Typography variant="caption" component="div" sx={{ color: 'text.secondary' }}>{hint}</Typography>}
            {rows && rows.length > 0 && (
              <Box component="ul" sx={{ listStyle: 'none', m: 0, mt: 1, p: 0 }}>
                {rows.map((row, index) => (
                  <Box component="li" key={`${row.label}-${index}`} sx={{ display: 'flex', gap: 1, py: 0.25, borderTop: 1, borderColor: 'divider' }}>
                    <Typography variant="body2" noWrap sx={{ flex: 1, minWidth: 0 }} title={row.label}>{row.label}</Typography>
                    <Typography variant="body2" noWrap sx={{ color: 'text.secondary', flexShrink: 0, maxWidth: '60%' }} title={row.value}>{row.value}</Typography>
                  </Box>
                ))}
              </Box>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

/** Two daily counts side by side: the first as `a`, the second as `b`. */
function perDay(first: { day: number; count: number }[], second: { day: number; count: number }[]) {
  const days = new Map<number, { day: number; a: number; b: number }>();
  for (const [list, key] of [[first, 'a'], [second, 'b']] as const) {
    for (const { day, count } of list) days.set(day, { ...(days.get(day) ?? { day, a: 0, b: 0 }), [key]: count });
  }
  return [...days.values()];
}

/** Daily bars for a short history; decoration next to the figure, so hidden from screen readers. */
function Bars({ days, first, series }: { days: { day: number; a: number; b?: number }[]; first: number; series: number }) {
  const total = (d: { a: number; b?: number }) => d.a + (d.b ?? 0);
  const byDay = new Map(days.map((d) => [d.day, d]));
  const values = Array.from({ length: series }, (_, i) => byDay.get(first + i));
  const peak = Math.max(1, ...values.map((d) => (d ? total(d) : 0)));
  return (
    <Box aria-hidden sx={{ display: 'flex', alignItems: 'flex-end', gap: '2px', height: 28, mt: 1 }}>
      {values.map((d, i) => (
        <Box key={i} sx={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', height: '100%' }}>
          {d?.b ? <Box sx={{ height: `${(d.b / peak) * 100}%`, bgcolor: 'success.main', opacity: 0.7 }} /> : null}
          <Box sx={{ height: d ? `${(d.a / peak) * 100}%` : 0, minHeight: d && d.a ? 2 : 0, bgcolor: 'primary.main', opacity: 0.8 }} />
        </Box>
      ))}
    </Box>
  );
}

function Group({ title, error, children }: { title: string; error: string; children: ReactNode }) {
  return (
    <Box component="section" sx={{ mt: 3 }}>
      <Typography variant="h6" sx={{ mb: 1 }}>{title}</Typography>
      {error ? <Alert severity="error">{error}</Alert> : (
        <Box sx={{ display: 'grid', gap: { xs: 1, sm: 2 }, gridTemplateColumns: 'repeat(auto-fill, minmax(min(100%, 260px), 1fr))', alignItems: 'stretch' }}>{children}</Box>
      )}
    </Box>
  );
}

/** Loads a group and reloads it every minute. */
function useGroup<T>(path: string) {
  const { data, error, reload } = useLoad(() => get<T>(path), [path]);
  useEffect(() => {
    const timer = setInterval(() => void reload(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [reload]);
  return { data, error };
}

function MailHealthGroup() {
  const { data, error } = useGroup<MailHealth>('/api/dashboard/mail-health');
  const auth = data?.auth;
  const sent = data?.outbound.domains.reduce((sum, d) => sum + d.delivered + d.bounced, 0) ?? 0;
  const bounced = data?.outbound.domains.reduce((sum, d) => sum + d.bounced, 0) ?? 0;
  const latency = data?.latency;
  const tls = data?.tls;
  return (
    <Group title={t('Mail health')} error={error}>
      <InsightCard
        data={data}
        title={t('Incoming mail authenticated')}
        value={auth ? percent(auth.aligned, auth.total) : undefined}
        hint={auth && (auth.total > 0 ? t('{{total}} messages in 7 days · SPF {{spf}}% · DKIM {{dkim}}%', { total: auth.total, spf: Math.round((auth.spf * 100) / auth.total), dkim: Math.round((auth.dkim * 100) / auth.total) }) : t('No data yet'))}
        rows={auth?.failing.map((f) => ({ label: f.domain, value: t('Unauthenticated: {{value}}', { value: f.count }) }))}
      />
      <InsightCard
        data={data}
        title={t('Outgoing mail bounced')}
        value={data ? percent(bounced, sent) : undefined}
        hint={data && (sent > 0 ? t('{{bounced}} of {{total}} in 7 days', { bounced, total: sent }) : t('No data yet'))}
        rows={data?.outbound.domains.filter((d) => d.bounced > 0).map((d) => ({ label: d.domain, value: t('{{bounced}} of {{total}}', { bounced: d.bounced, total: d.bounced + d.delivered }) }))}
      />
      <InsightCard
        data={data}
        title={t('Near the hourly sending limit')}
        value={data?.outbound.near_limit.length}
        rows={data?.outbound.near_limit.map((a) => ({ label: a.email, value: t('{{sent}} of {{limit}}', { sent: a.sent, limit: a.limit }) }))}
      />
      <InsightCard
        data={data}
        title={t('Median delivery time')}
        value={latency?.median != null ? span(latency.median) : undefined}
        hint={latency && (latency.p95 != null ? t('95th percentile {{value}}, last 24 hours', { value: span(latency.p95) }) : t('No data yet'))}
      />
      <InsightCard
        data={data}
        title={t('Oldest queued message')}
        value={latency ? (latency.oldest_queued != null ? span(Math.max(0, Date.now() / 1000 - latency.oldest_queued)) : t('None')) : undefined}
        hint={latency && latency.deferred_reasons.length > 0 ? t('Why mail is deferred') : undefined}
        rows={latency?.deferred_reasons.map((r) => ({ label: r.reason, value: String(r.count) }))}
      />
      <InsightCard
        data={data}
        title={t('Outgoing connections encrypted')}
        value={tls ? percent(tls.ok, tls.total) : undefined}
        hint={tls && (tls.total > 0 ? t('{{ok}} of {{total}} sessions in 7 days', { ok: tls.ok, total: tls.total }) : t('No data yet'))}
        rows={[
          ...(tls?.failing.map((f) => ({ label: f.domain, value: `${f.kind} ×${f.count}` })) ?? []),
          ...(tls?.reported.map((r) => ({ label: t('{{policy}} reported by other servers', { policy: r.policy.toUpperCase() }), value: t('{{successes}} ok, {{failures}} failed', { successes: r.successes, failures: r.failures }) })) ?? []),
        ]}
      />
    </Group>
  );
}

function AbuseGroup() {
  const { data, error } = useGroup<Abuse>('/api/dashboard/abuse');
  const learning = data?.learning;
  const spam = learning?.days.reduce((sum, d) => sum + d.spam, 0) ?? 0;
  const ham = learning?.days.reduce((sum, d) => sum + d.ham, 0) ?? 0;
  const filters = data?.filters;
  const attacked = data?.attacked;
  // Where the personal filter's verdict and the users' decisions differ.
  const outcome = (name: string) => learning?.feedback.filter((f) => f.outcome === name).reduce((sum, f) => sum + f.count, 0) ?? 0;
  const [wrong, cleared, missed, caught] = [outcome('wrong'), outcome('cleared'), outcome('missed'), outcome('caught')];
  return (
    <Group title={t('Abuse and spam')} error={error}>
      <InsightCard
        data={data}
        title={t('Spam filter training, 14 days')}
        value={learning ? spam + ham : undefined}
        hint={learning && (
          <>
            {t('Spam {{spam}} · not spam {{ham}} · people training {{people}}', { spam, ham, people: learning.learners })}
            <Bars first={learning.first_day} series={14} days={learning.days.map((d) => ({ day: d.day, a: d.spam, b: d.ham }))} />
            {t('Per day: spam (blue), not spam (green)')}
          </>
        )}
        rows={learning && [
          ...(wrong + cleared > 0 ? [{ label: t('Legitimate mail judged as spam'), value: t('{{value}} of {{total}}', { value: wrong, total: wrong + cleared }) }] : []),
          ...(missed + caught > 0 ? [{ label: t('Spam judged as legitimate'), value: t('{{value}} of {{total}}', { value: missed, total: missed + caught }) }] : []),
          ...learning.reports.map((r) => ({ label: t('{{type}} reports from other providers', { type: r.type }), value: String(r.count) })),
        ]}
      />
      <InsightCard
        data={data}
        title={t('Most attacked accounts, 24 hours')}
        value={attacked?.accounts.reduce((sum, a) => sum + a.failures, 0)}
        hint={attacked && t('Attempts on unknown accounts: {{value}}', { value: attacked.unknown_user })}
        rows={attacked?.accounts.map((a) => ({ label: a.email, value: t('Failed {{failures}} · addresses {{addresses}}', { failures: a.failures, addresses: a.addresses }) }))}
      />
      <InsightCard
        data={data}
        title={t('Blacklist hits')}
        value={filters?.blacklist_hits}
        hint={filters && t('Rules {{rules}} · senders blocked by users {{senders}}', { rules: filters.blacklist_rules, senders: filters.blocked_senders })}
        rows={[
          ...(filters?.top_rules.map((r) => ({ label: r.network, value: String(r.hits) })) ?? []),
          ...(filters && filters.greylisted > 0 ? [{ label: t('Greylisted senders, 7 days'), value: t('{{passed}} of {{total}} came back', { passed: filters.greylist_passed, total: filters.greylisted }) }] : []),
        ]}
      />
    </Group>
  );
}

function UsersGroup() {
  const { data, error } = useGroup<Users>('/api/dashboard/users');
  const usage = (row: Usage) => ({ label: row.email, value: row.quota > 0 ? t('{{used}} of {{quota}}', { used: formatBytes(row.used), quota: formatBytes(row.quota) }) : formatBytes(row.used) });
  const active = data?.active;
  const clients = data?.clients;
  const protection = data?.protection;
  return (
    <Group title={t('Users and storage')} error={error}>
      <InsightCard data={data} title={t('Largest mailboxes')} value={data?.storage.largest[0] ? formatBytes(data.storage.largest[0].used) : undefined} rows={data?.storage.largest.map(usage)} />
      <InsightCard data={data} title={t('Mailboxes over 80% of their quota')} value={data?.storage.near_quota_count} rows={data?.storage.near_quota.map((row) => ({ label: row.email, value: percent(row.used, row.quota) }))} />
      <InsightCard
        data={data}
        title={t('Active users, 24 hours')}
        value={active?.day}
        hint={active && t('{{week}} in 7 days · {{month}} in 30 days', { week: active.week, month: active.month })}
        rows={active && [{ label: t('Web sign-ins, 7 days'), value: String(active.web_week) }, { label: t('App password use, 7 days'), value: String(active.programs_week) }]}
      />
      <InsightCard
        data={data}
        title={t('Open web sessions')}
        value={clients?.sessions}
        hint={clients && t('App passwords {{apps}}, accounts with them {{accounts}} (mail {{mail}}, DAV {{dav}}, JMAP {{jmap}})', { apps: clients.app_passwords, accounts: clients.accounts_with_app_passwords, mail: clients.scopes.mail, dav: clients.scopes.dav, jmap: clients.scopes.jmap })}
        rows={clients && [...clients.browsers.map((b) => ({ label: b.name === 'Other' ? t('Other') : b.name, value: String(b.count) })), ...(clients.mobile > 0 ? [{ label: t('Mobile'), value: String(clients.mobile) }] : [])]}
      />
      <InsightCard
        data={data}
        title={t('Accounts with a second factor')}
        value={protection ? percent(protection.any, protection.accounts) : undefined}
        hint={protection && t('{{any}} of {{accounts}} · authenticator app {{totp}} · passkey {{passkeys}}', { any: protection.any, accounts: protection.accounts, totp: protection.totp, passkeys: protection.passkeys })}
      />
    </Group>
  );
}

function OperationsGroup() {
  const { data, error } = useGroup<Operations>('/api/dashboard/operations');
  const backup = data?.backup;
  const notifications = data?.notifications;
  const groupware = data?.groupware;
  const dkim = data?.dkim;
  const lastHint = backup && (backup.last?.status === 'failed' ? t('The latest run failed') : backup.last?.status === 'running' ? t('A backup is running') : backup.failed_week > 0 ? t('Failed runs in 7 days: {{value}}', { value: backup.failed_week }) : backup.last_ok ? t('{{value}} copied', { value: formatBytes(backup.last?.bytes ?? 0) }) : undefined);
  return (
    <Group title={t('Operations')} error={error}>
      <InsightCard
        data={data}
        title={t('Last successful backup')}
        value={backup ? (backup.last_ok ? t('{{value}} ago', { value: span(Date.now() / 1000 - backup.last_ok) }) : t('Never')) : undefined}
        hint={lastHint}
      />
      <InsightCard
        data={data}
        title={t('Domains without a DKIM key')}
        value={dkim?.unsigned_count}
        rows={dkim && [...dkim.unsigned.map((domain) => ({ label: domain, value: t('No key') })), ...dkim.old_keys.map((domain) => ({ label: domain, value: t('Over a year old') }))]}
      />
      <InsightCard
        data={data}
        title={t('Failing webhooks')}
        value={notifications?.failing_count}
        hint={notifications && t('Webhooks {{hooks}} · push subscriptions {{push}} (expired {{expired}})', { hooks: notifications.webhooks, push: notifications.push, expired: notifications.push_expired })}
        rows={notifications?.failing.map((hook) => ({ label: hook.host, value: hook.status }))}
      />
      <InsightCard
        data={data}
        title={t('Calendar events')}
        value={groupware?.events}
        hint={groupware && (
          <>
            {t('Tasks {{tasks}} · shared {{shares}} · contacts {{contacts}} · accounts with calendars {{calendarUsers}}, with contacts {{contactUsers}}', {
              tasks: groupware.tasks, shares: groupware.shares, contacts: groupware.contacts, calendarUsers: groupware.accounts_with_events, contactUsers: groupware.accounts_with_contacts,
            })}
            <Bars first={groupware.first_day} series={14} days={perDay(groupware.contacts_added, groupware.calendar_changed)} />
            {t('Per day: contacts added (blue), calendar changes (green)')}
          </>
        )}
      />
    </Group>
  );
}

/** Mail health, abuse, users and operations: the figures the charts above do not show. */
export function DashboardInsights() {
  return (
    <Box data-testid="insights">
      <MailHealthGroup />
      <AbuseGroup />
      <UsersGroup />
      <OperationsGroup />
    </Box>
  );
}
