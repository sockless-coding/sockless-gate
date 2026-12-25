-- Made-up statistics for every host in the dev environment, used by "run sample". Replaces the statistics that are there.
-- The result is what CollectStatistics would have made of 30 days of traffic: each request is in a minute, an hour and a
-- day total, and refused requests are listed one by one as well. Keep this file ASCII: Windows PowerShell pipes it.
BEGIN;
SET LOCAL TimeZone = 'UTC';

-- The collector may be writing. The same order of tables as there, so the two can't block each other.
LOCK TABLE "Traffic", "Visits", "BlockedRequests" IN SHARE ROW EXCLUSIVE MODE;
DELETE FROM "Traffic";
DELETE FROM "Visits";
DELETE FROM "BlockedRequests";

-- Country, share of normal visitors, share of attacks. The number gives each country its own example addresses.
CREATE TEMP TABLE sample_country ON COMMIT DROP AS
SELECT * FROM (VALUES
    (0, 'SE', 0.60, 0.02), (1, 'LAN', 0.14, 0.00), (2, 'NO', 0.07, 0.01), (3, 'DE', 0.05, 0.08), (4, 'FI', 0.04, 0.00),
    (5, 'GB', 0.03, 0.04), (6, 'US', 0.05, 0.27), (7, 'NL', 0.02, 0.14), (8, 'CN', 0.00, 0.20), (9, 'RU', 0.00, 0.14),
    (10, 'BR', 0.00, 0.06), (11, 'IN', 0.00, 0.04)) AS c (number, code, visits, attacks);

-- Busiest first by name, so the hosts differ. "passes" follows the host's policy; local addresses always pass.
CREATE TEMP TABLE sample_host ON COMMIT DROP AS
SELECT h."Id" AS id, h."WafEnabled" AS waf, p."Kind" AS kind, p."Countries" AS countries,
    row_number() OVER (ORDER BY h."Name", h."Id") AS number,
    900.0 / row_number() OVER (ORDER BY h."Name", h."Id") AS per_hour
FROM "Hosts" h JOIN "AccessPolicies" p ON p."Id" = h."AccessPolicyId";

-- Five-minute steps for the last two days, whole hours before that. Only steps that have ended, so nothing is in the future.
CREATE TEMP TABLE sample_step ON COMMIT DROP AS
SELECT at, length, extract(epoch FROM length)::float8 / 3600
        * (0.12 + 0.88 * power(sin(pi() * (extract(epoch FROM at)::float8 / 3600 + 20) / 24), 2))  -- quiet at 04, busy at 16 UTC
        * CASE WHEN extract(isodow FROM at) > 5 THEN 1.3 ELSE 1 END AS load,
    extract(epoch FROM length)::float8 / 3600 AS hours,
    extract(epoch FROM now() - at)::float8 / 3600 AS age
FROM (
    SELECT generate_series(date_trunc('day', now()) - interval '30 days', date_trunc('hour', now()) - interval '48 hours', interval '1 hour') AS at, interval '1 hour' AS length
    UNION ALL
    SELECT generate_series(date_trunc('hour', now()) - interval '47 hours', now() - interval '5 minutes', interval '5 minutes'), interval '5 minutes'
) s;

-- Expected requests per step, host, outcome and country. Outcome numbers are those of the enum Outcome.
CREATE TEMP TABLE sample ON COMMIT DROP AS
SELECT at, length, host, host_number, outcome, country, floor(expected * (0.7 + 0.6 * random()) + random())::bigint AS requests, random() AS spread, random() AS size
FROM (
    -- 0 Served and 1 BackendError. The second host had two outages.
    SELECT s.at, s.length, h.id AS host, h.number AS host_number, o.outcome, CASE WHEN h.kind = 'LanOnly' THEN '' ELSE c.code END AS country,
        h.per_hour * s.load * c.visits * CASE WHEN o.outcome = 1 THEN f.failing ELSE 1 - f.failing END AS expected
    FROM sample_step s CROSS JOIN sample_host h CROSS JOIN sample_country c CROSS JOIN (VALUES (0), (1)) AS o (outcome)
    CROSS JOIN LATERAL (SELECT CASE WHEN h.number = 2 AND (s.age BETWEEN 5 AND 6 OR s.age BETWEEN 76 AND 80) THEN 0.6 ELSE 0.004 END AS failing) f
    WHERE c.visits > 0 AND CASE h.kind
        WHEN 'LanOnly' THEN c.code = 'LAN'
        WHEN 'AllowCountries' THEN c.code = 'LAN' OR c.code = ANY(h.countries)
        WHEN 'BlockCountries' THEN c.code <> ALL(h.countries)
        ELSE true END
    UNION ALL
    -- 2 GeoBlocked
    SELECT s.at, s.length, h.id, h.number, 2, c.code, 12 * s.hours * (c.attacks + c.visits / 4)
    FROM sample_step s CROSS JOIN sample_host h CROSS JOIN sample_country c
    WHERE c.code <> 'LAN' AND (h.kind = 'AllowCountries' AND c.code <> ALL(h.countries) OR h.kind = 'BlockCountries' AND c.code = ANY(h.countries))
    UNION ALL
    -- 3 Firewall, 4 Banned and 6 RateLimited. The first host was attacked nine hours ago and a week ago; the bans come right after.
    SELECT s.at, s.length, h.id, h.number, o.outcome, c.code,
        s.hours * c.attacks * CASE o.outcome
            WHEN 6 THEN 1
            WHEN 3 THEN CASE WHEN h.number = 1 AND (s.age BETWEEN 8 AND 9 OR s.age BETWEEN 168 AND 170) THEN 250 ELSE 5 END
            ELSE CASE WHEN h.number = 1 AND (s.age BETWEEN 6 AND 8 OR s.age BETWEEN 165 AND 168) THEN 120 ELSE 2 END END
    FROM sample_step s CROSS JOIN sample_host h CROSS JOIN sample_country c CROSS JOIN (VALUES (3), (4), (6)) AS o (outcome)
    WHERE h.waf AND c.attacks > 0 AND CASE h.kind
        WHEN 'LanOnly' THEN false
        WHEN 'AllowCountries' THEN c.code = ANY(h.countries)
        WHEN 'BlockCountries' THEN c.code <> ALL(h.countries)
        ELSE true END
    UNION ALL
    -- 5 OutsideLan, where no country is looked up
    SELECT s.at, s.length, h.id, h.number, 5, '', 0.7 * s.hours
    FROM sample_step s CROSS JOIN sample_host h WHERE h.kind = 'LanOnly'
    UNION ALL
    -- 7 Maintenance, for two hours four days ago. Nobody on the LAN sees that page.
    SELECT s.at, s.length, h.id, h.number, 7, c.code, h.per_hour * s.load * c.visits
    FROM sample_step s CROSS JOIN sample_host h CROSS JOIN sample_country c
    WHERE h.kind <> 'LanOnly' AND c.code <> 'LAN' AND s.age BETWEEN 100 AND 102
) e;
DELETE FROM sample WHERE requests = 0;

-- Response times are the share answered within each of TrafficBucket.TimeLimits. Every other host is slower, and refused
-- requests have none.
INSERT INTO "Traffic" ("Size", "Start", "HostId", "Outcome", "Country", "Requests", "Bytes", "Time1", "Time2", "Time3", "Time4", "Time5", "Time6", "Time7", "Time8")
SELECT b.size, date_trunc(b.unit, s.at), s.host, s.outcome, s.country, sum(s.requests), sum(s.bytes),
    sum(t[1]), sum(t[2] - t[1]), sum(t[3] - t[2]), sum(t[4] - t[3]), sum(t[5] - t[4]), sum(t[6] - t[5]), sum(t[7] - t[6]), sum(t[8] - t[7])
FROM (
    SELECT *, (requests * CASE WHEN outcome < 2 THEN 60000.0 / host_number * (0.5 + size) ELSE 1000 END)::bigint AS bytes,
        (SELECT array_agg(CASE WHEN outcome < 2 THEN floor(requests * share + spread)::bigint ELSE 0 END ORDER BY place)
         FROM unnest(CASE
            WHEN outcome = 1 THEN ARRAY[0.10, 0.15, 0.20, 0.30, 0.40, 0.50, 0.90, 1.0]
            WHEN host_number % 2 = 0 THEN ARRAY[0.20, 0.42, 0.70, 0.86, 0.95, 0.99, 0.999, 1.0]
            ELSE ARRAY[0.55, 0.78, 0.92, 0.97, 0.99, 0.998, 0.9998, 1.0] END) WITH ORDINALITY AS x (share, place)) AS t
    FROM sample
) s
JOIN (VALUES (0, 'minute', interval '48 hours'), (1, 'hour', interval '31 days'), (2, 'day', interval '366 days')) AS b (size, unit, kept)
    ON s.at >= now() - b.kept AND (b.size > 0 OR s.length < interval '1 hour')
GROUP BY b.size, date_trunc(b.unit, s.at), s.host, s.outcome, s.country;

-- Page views are a small part of what was served. Kind numbers are those of the enum VisitKind: 0 Page, 1 Referrer, 2 Browser,
-- 3 System.
CREATE TEMP TABLE sample_visit ON COMMIT DROP AS
SELECT s.at, s.length, s.host, n.kind, n.name, sum(floor(s.requests * 0.06 * n.share + random()))::bigint AS views
FROM sample s CROSS JOIN (VALUES
    (0, '/', 0.40), (0, '/login', 0.16), (0, '/docs/getting-started', 0.14), (0, '/docs/backup', 0.09), (0, '/search', 0.08),
    (0, '/settings/profile', 0.06), (0, '/about', 0.04), (0, '/docs/release-notes', 0.03),
    (1, '', 0.22), (1, 'search.example.net', 0.14), (1, 'forum.example.org', 0.05), (1, 'news.example.com', 0.03), (1, 'chat.example.org', 0.02),
    (2, 'Chrome', 0.44), (2, 'Safari', 0.22), (2, 'Edge', 0.13), (2, 'Firefox', 0.13), (2, 'Samsung Internet', 0.04), (2, 'Opera', 0.02), (2, 'Other', 0.02),
    (3, 'Windows', 0.42), (3, 'iOS', 0.20), (3, 'Android', 0.20), (3, 'macOS', 0.11), (3, 'Linux', 0.06), (3, 'Other', 0.01)) AS n (kind, name, share)
WHERE s.outcome = 0
GROUP BY s.at, s.length, s.host, n.kind, n.name;

INSERT INTO "Visits" ("Size", "Start", "HostId", "Kind", "Name", "Views")
SELECT b.size, date_trunc(b.unit, s.at), s.host, s.kind, s.name, sum(s.views)
FROM sample_visit s
JOIN (VALUES (0, 'minute', interval '48 hours'), (1, 'hour', interval '31 days'), (2, 'day', interval '31 days')) AS b (size, unit, kept)
    ON s.at >= now() - b.kept AND (b.size > 0 OR s.length < interval '1 hour')
WHERE s.views > 0
GROUP BY b.size, date_trunc(b.unit, s.at), s.host, s.kind, s.name;

CREATE TEMP TABLE sample_probe ON COMMIT DROP AS
SELECT * FROM (VALUES
    (0, 'GET', '/.env', 'vpatch-env-access'),
    (1, 'GET', '/.git/config', 'vpatch-git-config'),
    (2, 'POST', '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', 'vpatch-CVE-2017-9841'),
    (3, 'GET', '/search', 'SQL Injection Attack Detected via libinjection [942100] in ARGS.q'),
    (4, 'GET', '/search', 'XSS Attack Detected via libinjection [941100] in ARGS.q'),
    (5, 'POST', '/login', 'SQL Injection Attack Detected via libinjection [942100] in ARGS.user'),
    (6, 'GET', '/wp-config.php.bak', 'Restricted File Access Attempt [930130] in REQUEST_FILENAME')) AS p (number, method, path, rule);

-- In order of time, because the page sorts by number. Only example addresses (RFC 5737), a few of them much more often.
INSERT INTO "BlockedRequests" ("At", "HostId", "Outcome", "ClientIp", "Country", "Method", "Path", "Rule")
SELECT r.at, r.host, r.outcome,
    CASE WHEN r.outcome = 5 THEN '192.0.2.' || 1 + floor(20 * r.who)::int ELSE '203.0.113.' || 1 + c.number * 20 + floor(20 * r.who)::int END,
    r.country,
    CASE WHEN r.outcome IN (3, 4) THEN p.method ELSE 'GET' END,
    CASE WHEN r.outcome IN (3, 4) THEN p.path WHEN r.outcome = 6 THEN '/login' ELSE (ARRAY['/', '/', '/login', '/favicon.ico', '/robots.txt'])[1 + floor(5 * r.what)::int] END,
    CASE WHEN r.outcome = 3 THEN p.rule END
FROM (
    SELECT s.at + s.length * random() AS at, s.host, s.outcome, s.country, power(random(), 3) AS who, random() AS what
    FROM sample s CROSS JOIN LATERAL generate_series(1, s.requests)
    WHERE s.outcome BETWEEN 2 AND 6 AND s.at >= now() - interval '14 days'
) r
LEFT JOIN sample_country c ON c.code = r.country
JOIN sample_probe p ON p.number = floor(7 * r.what)::int
ORDER BY r.at;

COMMIT;
