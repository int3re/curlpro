#!/usr/bin/env bash
# Run from the repository root on a Linux x64 runner.
set -euo pipefail

mode=${1:?expected full, compatibility or integration}
runner=()
selection=()
case "$mode" in
  full) ;;
  compatibility) selection=(-m "not (network or browser or free_threaded)") ;;
  integration) selection=(-m "network or browser") ;;
  *) exit 2 ;;
esac

if [[ $mode != compatibility ]]; then
  google-chrome --version
  runner=(xvfb-run -a -s "-screen 0 1600x1000x24")
  export CURLPRO_TEST_RENDERERS=software
fi

# The echo stand must already be listening during pytest collection.
echo_server=echo-server_linux_amd64
curl -fsSL --retry 3 "https://github.com/wi1dcard/fingerproxy/releases/download/v1.2.3/$echo_server" -o "$RUNNER_TEMP/$echo_server"
grep "  $echo_server$" tools/echo-server.sha256sum | (cd "$RUNNER_TEMP" && sha256sum -c -)
chmod +x "$RUNNER_TEMP/$echo_server"
"$RUNNER_TEMP/$echo_server" -listen-addr localhost:8443 \
  -cert-filename capture/certs/tls.crt -certkey-filename capture/certs/tls.key >"$RUNNER_TEMP/echo.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
if ! curl --noproxy '*' -kfSs --retry 8 --retry-connrefused --retry-delay 1 https://localhost:8443/json -o /dev/null; then
  tail -n 20 "$RUNNER_TEMP/echo.log"
  exit 1
fi
kill -0 "$pid"

cd python
report="$RUNNER_TEMP/pytest.xml"
"${runner[@]}" python -m pytest tests -q -rs --tb=short "${selection[@]}" --junitxml="$report"
python - "$mode" "$report" <<'PY'
import sys
import xml.etree.ElementTree as ET

mode, report = sys.argv[1:]
cases = ET.parse(report).findall(".//testcase")
names = {(case.get("classname"), case.get("name")) for case in cases}
skipped = [case.get("name") for case in cases if case.find("skipped") is not None]
if skipped:
    sys.exit(f"Unexpected skips in {mode}: {skipped}")
if mode == "full" and (len(names) != len(cases) or len(names) < 1055):
    sys.exit(f"Expected at least 1055 unique cases, got {len(names)} in {len(cases)} results")
print(f"{mode}: {len(names)} distinct tests passed, zero skips")
PY
