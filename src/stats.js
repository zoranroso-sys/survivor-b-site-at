// Statistics queries, shared by the admin console (/api/stats/<tool>) and the MCP server (/mcp).
// Everything is read-only and aggregated; there are no per-person records to return.

const range = {
  from: { type: 'string', description: 'First day, YYYY-MM-DD (UTC). Default: 27 days before "to".' },
  to: { type: 'string', description: 'Last day, YYYY-MM-DD (UTC). Default: today.' }
};
const limit = { limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Rows to return. Default 10.' } };
const ro = { readOnlyHint: true, openWorldHint: false };

export const STATS_TOOLS = [
  { name: 'get_overview', title: 'Overview', description: 'Page views, daily-unique visitors, newsletter signups, wishlist clicks and trailer plays for a date range, with the previous period of the same length for comparison.', inputSchema: { type: 'object', properties: range }, annotations: ro },
  { name: 'get_timeseries', title: 'Daily series', description: 'One row per day: views, visitors and named events.', inputSchema: { type: 'object', properties: range }, annotations: ro },
  { name: 'top_pages', title: 'Top pages', description: 'Most viewed pages.', inputSchema: { type: 'object', properties: { ...range, ...limit } }, annotations: ro },
  { name: 'top_referrers', title: 'Top referrers', description: 'Sites that sent visitors (host names), plus "(direct)".', inputSchema: { type: 'object', properties: { ...range, ...limit } }, annotations: ro },
  { name: 'top_countries', title: 'Top countries', description: 'Visitors by country (ISO 3166 two-letter codes from Cloudflare).', inputSchema: { type: 'object', properties: { ...range, ...limit } }, annotations: ro },
  { name: 'campaign_report', title: 'Campaigns', description: 'Views and visitors per utm_campaign value.', inputSchema: { type: 'object', properties: { ...range, ...limit } }, annotations: ro },
  { name: 'devices', title: 'Devices', description: 'Desktop, mobile and tablet share.', inputSchema: { type: 'object', properties: range }, annotations: ro },
  { name: 'newsletter_growth', title: 'Newsletter growth', description: 'Newsletter signups per day and running total within the range.', inputSchema: { type: 'object', properties: range }, annotations: ro }
];

const isDay = s => /^\d{4}-\d{2}-\d{2}$/.test(s || '') && !isNaN(Date.parse(s));
const shift = (d, n) => new Date(Date.parse(d) + n * 86400000).toISOString().slice(0, 10);
function window(args) {
  const to = isDay(args.to) ? args.to : new Date().toISOString().slice(0, 10);
  let from = isDay(args.from) ? args.from : shift(to, -27);
  if (from > to) throw new Error('"from" is after "to".');
  if ((Date.parse(to) - Date.parse(from)) / 86400000 > 730) from = shift(to, -730);
  return { from, to, days: (Date.parse(to) - Date.parse(from)) / 86400000 + 1 };
}
const lim = a => Math.min(100, Math.max(1, parseInt(a.limit, 10) || 10));

async function totals(env, from, to) {
  const t = await env.DB.prepare("SELECT COALESCE(SUM(views),0) AS views, COALESCE(SUM(visitors),0) AS visitors FROM stats_daily WHERE dim = 'total' AND day BETWEEN ? AND ?").bind(from, to).first();
  const { results } = await env.DB.prepare('SELECT name, SUM(count) AS n FROM events_daily WHERE day BETWEEN ? AND ? GROUP BY name').bind(from, to).all();
  const ev = Object.fromEntries(results.map(r => [r.name, r.n]));
  return { views: t.views, visitors: t.visitors, newsletter_signups: ev.newsletter_signup || 0, wishlist_clicks: ev.wishlist_click || 0, trailer_plays: ev.trailer_play || 0, presskit_downloads: ev.presskit_download || 0 };
}
async function top(env, dim, w, n) {
  const { results } = await env.DB.prepare('SELECT value, SUM(views) AS views, SUM(visitors) AS visitors FROM stats_daily WHERE dim = ? AND day BETWEEN ? AND ? GROUP BY value ORDER BY visitors DESC, views DESC LIMIT ?').bind(dim, w.from, w.to, n).all();
  return results;
}

export async function runStatsTool(env, name, args = {}) {
  const w = window(args);
  switch (name) {
    case 'get_overview': {
      const prevTo = shift(w.from, -1), prevFrom = shift(w.from, -w.days);
      const [cur, prev] = await Promise.all([totals(env, w.from, w.to), totals(env, prevFrom, prevTo)]);
      const change = {};
      for (const k of Object.keys(cur)) change[k] = prev[k] ? Math.round((cur[k] - prev[k]) / prev[k] * 1000) / 10 : null;
      return { range: { from: w.from, to: w.to }, current: cur, previous: { from: prevFrom, to: prevTo, ...prev }, change_percent: change };
    }
    case 'get_timeseries': {
      const { results: s } = await env.DB.prepare("SELECT day, views, visitors FROM stats_daily WHERE dim = 'total' AND day BETWEEN ? AND ?").bind(w.from, w.to).all();
      const { results: e } = await env.DB.prepare('SELECT day, name, count FROM events_daily WHERE day BETWEEN ? AND ?').bind(w.from, w.to).all();
      const rows = [];
      for (let d = w.from; d <= w.to; d = shift(d, 1)) {
        const t = s.find(x => x.day === d) || {};
        const row = { day: d, views: t.views || 0, visitors: t.visitors || 0 };
        for (const x of e.filter(x => x.day === d)) row[x.name] = x.count;
        rows.push(row);
      }
      return { range: { from: w.from, to: w.to }, rows };
    }
    case 'top_pages': return { range: { from: w.from, to: w.to }, rows: await top(env, 'page', w, lim(args)) };
    case 'top_referrers': return { range: { from: w.from, to: w.to }, rows: await top(env, 'referrer', w, lim(args)) };
    case 'top_countries': return { range: { from: w.from, to: w.to }, rows: await top(env, 'country', w, lim(args)) };
    case 'campaign_report': return { range: { from: w.from, to: w.to }, rows: await top(env, 'campaign', w, lim(args)) };
    case 'devices': return { range: { from: w.from, to: w.to }, rows: await top(env, 'device', w, 3) };
    case 'newsletter_growth': {
      const { results } = await env.DB.prepare("SELECT day, count FROM events_daily WHERE name = 'newsletter_signup' AND day BETWEEN ? AND ? ORDER BY day").bind(w.from, w.to).all();
      let run = 0;
      return { range: { from: w.from, to: w.to }, note: 'Counts confirmed requests to MailerLite from this site; double opt-in confirmations happen in MailerLite.', rows: results.map(r => ({ day: r.day, signups: r.count, running_total: (run += r.count) })) };
    }
    default: throw new Error('Unknown statistic: ' + name);
  }
}
