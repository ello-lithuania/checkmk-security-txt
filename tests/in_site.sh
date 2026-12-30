#!/bin/bash
# Runs as the site user inside a Checkmk container; the repository is in /src.
set -euo pipefail
cd ~
cp -r /src/plugins/security_txt local/lib/python3/cmk_addons/plugins/
chmod 755 local/lib/python3/cmk_addons/plugins/security_txt/libexec/check_security_txt
echo "== package"
# Some Checkmk versions print the template, others write it to a file.
mkp template security_txt > tmp/security_txt.printed
M=$(find -L tmp/check_mk -name "security_txt.manifest*" -type f 2>/dev/null | head -1)
M=${M:-tmp/security_txt.printed}; echo "manifest: $M"
python3 /src/package.py "$M" /src/DESCRIPTION.txt
mkp package "$M"
mkp list
cp var/check_mk/packages_local/security_txt-1.0.0.mkp /out/
echo "== reinstall from the file"
mkp disable security_txt 1.0.0
test ! -e local/lib/python3/cmk_addons/plugins/security_txt/libexec/check_security_txt
mkp enable security_txt 1.0.0
test -x local/lib/python3/cmk_addons/plugins/security_txt/libexec/check_security_txt
omd restart apache >/dev/null
sleep 3
api() { curl -sS --fail-with-body -H "Authorization: Bearer cmkadmin testpw-local" -H 'Content-Type: application/json' -H 'Accept: application/json' "$@"; echo; }
B=http://localhost:5000/$OMD_SITE/check_mk/api/1.0
echo "== host and rules"
api -X POST $B/domain-types/host_config/collections/all -d '{"folder":"/","host_name":"web","attributes":{"ipaddress":"127.0.0.1","tag_agent":"no-agent"}}' > /tmp/reply.json; cut -c1-200 /tmp/reply.json
rule() { python3 - "$1" <<'P' > /tmp/rule.json
import json, sys
print(json.dumps({"ruleset": "active_checks:security_txt", "folder": "/", "properties": {"disabled": False}, "value_raw": sys.argv[1], "conditions": {}}))
P
api -X POST $B/domain-types/rule/collections/all -d @/tmp/rule.json > /tmp/reply.json; cut -c1-300 /tmp/reply.json; }
rule "{'host': 'securitytxt.org', 'expires': ('fixed', (2592000.0, 604800.0))}"
rule "{'host': 'github.com', 'expires': ('no_levels', None), 'port': 443, 'timeout': 15}"
rule "{'host': 'example.com', 'expires': ('fixed', (2592000.0, 604800.0)), 'missing': 'warn'}"
echo "== configuration"
cmk -N web > /tmp/nagios.cfg; grep -A2 -i 'security_txt' /tmp/nagios.cfg | cut -c1-200
cmk -R
sleep 4
for h in securitytxt.org github.com example.com; do
  lq "COMMAND [$(date +%s)] SCHEDULE_FORCED_SVC_CHECK;web;security.txt $h;$(date +%s)"
done
sleep 12
echo "== results"
lq "GET services\nColumns: description state plugin_output perf_data\nFilter: description ~ security.txt" | tee /out/results.txt
test "$(wc -l < /out/results.txt)" = 3
grep -q '^security.txt securitytxt.org;[012];1 contact\|^security.txt securitytxt.org;[012];[0-9]* contact' /out/results.txt
grep -q '^security.txt github.com;[012];[0-9]* contact' /out/results.txt
grep -q '^security.txt example.com;1;No security.txt' /out/results.txt
python3 -c "import cmk_addons.plugins.security_txt.graphing.security_txt as g; print(g.metric_security_txt_remaining.name)"
cmk -M check_security_txt > /tmp/man.txt 2>/dev/null || true; cut -c1-150 /tmp/man.txt
