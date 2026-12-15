#!/usr/bin/env bash
# Prints the JUnit totals and one line per skipped test (with the reason) from
# Tomcat's Ant test reports (output/build/logs/TEST-*.txt), so the pass count
# and every skip reason are the last lines of the job log.
set -u
shopt -s nullglob
files=(output/build/logs/TEST-*.txt)
echo "Test report files: ${#files[@]}"
if [ ${#files[@]} -eq 0 ]; then
  echo "No test reports found"
  exit 1
fi
JVER=$(java -version 2>&1 | head -1)
SUMMARY="${RUNNER_TEMP:-/tmp}/seal-test-summary.txt"
awk '
  /^Testsuite: / { suite=$2 }
  /^Tests run: / {
    gsub(",", "", $0); split($0, a, " ")
    run+=a[3]; fail+=a[5]; err+=a[7]; skip+=a[9]; suites++
  }
  /^Testcase: / { tc=$2 }
  /^[ \t]*SKIPPED/ {
    msg=$0; sub(/^[ \t]*SKIPPED:?[ \t]*/, "", msg)
    if (msg == "") msg = "(no message)"
    printf "SKIPROW\t%s\t%s\t%s\n", suite, tc, msg
  }
  /^[ \t]*(FAILED|Caused an ERROR)/ { printf "FAILROW\t%s\t%s\n", suite, tc }
  END {
    printf "TOTAL: suites=%d tests=%d passed=%d failures=%d errors=%d skipped=%d\n", suites, run, run-fail-err-skip, fail, err, skip
  }' "${files[@]}" > "$SUMMARY"
while IFS=$'\t' read -r _ suite tc; do
  echo "FAILED ${suite}#${tc}"
done < <(awk '/^FAILROW/' "$SUMMARY")
# One line per skipped test: the runner message plus the JUnit Assume statement
# (from the test method's source) that caused the skip, explained in plain words.
while IFS=$'\t' read -r _ suite tc msg; do
  f="test/$(echo "$suite" | tr . /).java"
  m="${tc%%[*}"
  src=""
  if [ -f "$f" ]; then
    src=$(awk -v m="$m" '
      $0 ~ ("void " m "\\(") { inm=1 }
      inm && /Assume\.|assume[A-Z][a-zA-Z]*\(/ { gsub(/^[ \t]+/, ""); printf "%s:%d: %s", FILENAME, NR, $0; exit }
    ' "$f")
    if [ -z "$src" ]; then
      src=$(grep -n -m1 -E 'Assume\.|assume[A-Z][a-zA-Z]*\(' "$f" | sed -e "s|^|$f:|" -e 's/:[ \t]*/: /2')
    fi
  fi
  why=""
  case "$src $tc $msg" in
    *assumeFalse*isJre9Available*) why="test applies only to Java 8 and earlier runtimes (assumes JreCompat.isJre9Available() is false); this leg runs ${JVER}, so JUnit skips it by design" ;;
    *assumeTrue*isJre*Available*) why="test needs a newer Java runtime than this leg provides (${JVER})" ;;
    *URLClassLoader*) why="test needs the application class loader to be a URLClassLoader, which is only true on Java 8; this leg runs ${JVER}" ;;
    *IPv6*|*Inet6*|*ipv6*) why="test needs a globally routable IPv6 address on the host; GitHub-hosted runners have none" ;;
    *"[OpenSSL"*) why="OpenSSL/APR variant: the tomcat-native library was not loadable in this JVM" ;;
    *FFM*|*panama*|*Panama*) why="OpenSSL FFM (Panama) variant: the JVM/OpenSSL combination does not support it on this leg" ;;
  esac
  echo "SKIPPED ${suite}#${tc} -- reason: ${why:-see assumption} -- runner message: ${msg} -- assumption source: ${src:-n/a}"
done < <(awk '/^SKIPROW/' "$SUMMARY")
grep '^TOTAL:' "$SUMMARY"
echo "Test summary complete"
