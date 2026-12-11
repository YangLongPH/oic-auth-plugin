#!/usr/bin/env bash
# Starts Jenkins with this plugin (mvn hpi:run) in a throwaway JENKINS_HOME and runs the Playwright tests.
# Maven arguments (e.g. -s settings.xml) are passed through: src/test/e2e/run.sh -s ~/settings.xml
set -euo pipefail

cd "$(dirname "$0")"
E2E_DIR=$(pwd)
PORT=${E2E_PORT:-8089}
export E2E_JENKINS_URL="http://localhost:$PORT/jenkins/"
JENKINS_HOME_DIR=$(mktemp -d)
mkdir -p "$JENKINS_HOME_DIR/init.groovy.d"
cp init.groovy "$JENKINS_HOME_DIR/init.groovy.d/e2e.groovy"

LOG="$JENKINS_HOME_DIR/hpi-run.log"
(cd ../../.. && mvn "$@" hpi:run -Dport="$PORT" -DjenkinsHome="$JENKINS_HOME_DIR" \
    -Djenkins.install.runSetupWizard=false -Dspotbugs.skip -Dcheckstyle.skip >"$LOG" 2>&1) &
MVN_PID=$!
trap 'kill $MVN_PID 2>/dev/null; pkill -f "jenkinsHome=$JENKINS_HOME_DIR" 2>/dev/null; rm -rf "$JENKINS_HOME_DIR"' EXIT

echo "Waiting for $E2E_JENKINS_URL (log: $LOG)"
for _ in $(seq 1 180); do
  if curl -s -o /dev/null -w '%{http_code}' "${E2E_JENKINS_URL}login" | grep -q 200; then
    break
  fi
  if ! kill -0 $MVN_PID 2>/dev/null; then
    tail -50 "$LOG"
    exit 1
  fi
  sleep 2
done

cd "$E2E_DIR"
[ -d node_modules ] || npm install --no-audit --no-fund
npx playwright test
