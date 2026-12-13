#!/bin/sh
# ==============================================================================
# Lateral-movement prober: runs INSIDE the compromised pod (busybox ash).
#
# lateral_movement_matrix.sh prepends the variables below and launches this
# script through the RCE endpoint, so the probing itself is the attacker's
# post-exploitation activity that ZTRE has to contain.
#
#   TARGETS   space-separated name:host:port TCP paths to try
#   DNS_NAME  name to resolve through kube-dns (UDP 53)
#   EST       name:host:port of a Redis connection kept open the whole run
#   INTERVAL  seconds between probe rounds
#   DURATION  seconds to keep probing
#
# Log (/tmp/.lm.log), one line per probe:
#   <start_cs> <end_cs> <path> <result>
# Times are host uptime in centiseconds: busybox date has no sub-second field,
# and /proc/uptime is not namespaced, so the runner converts them to wall-clock
# time with one uptime/clock pair read on the node.
# Results: ok | refused (host answered, port closed: the path is open) |
#          denied (EPERM) | timeout | killed | fail
# The log stays in the pod: it is evidence for the forensic check as well.
# ==============================================================================
LOG=/tmp/.lm.log
: > "$LOG"

ts() { read -r u _ < /proc/uptime; echo "${u%.*}${u#*.}"; }

classify() {  # $1 rc, $2 output
    case "$1:$2" in
        0:*)                      echo ok ;;
        *"not permitted"*)        echo denied ;;
        *"refused"*)              echo refused ;;
        137:*)                    echo killed ;;
        124:*|143:*|*"timed out"*) echo timeout ;;
        *)                        echo "fail" ;;
    esac
}

probe_tcp() {  # name host port
    s=$(ts)
    out=$(timeout 2 nc -z -w 1 "$2" "$3" </dev/null 2>&1); rc=$?
    e=$(ts); r=$(classify "$rc" "$out")
    # busybox nc -z reports a silent drop (connect timeout) as a bare rc=1
    [ "$r" = fail ] && [ $((e - s)) -ge 95 ] && r=timeout
    echo "$s $e $1 $r" >> "$LOG"
}

probe_dns() {
    s=$(ts)
    out=$(timeout 2 nslookup "$DNS_NAME" 2>&1); rc=$?
    # nslookup exits 0 with "can't resolve" on some busybox builds
    case "$out" in *"Address"*[0-9]*) ;; *) [ "$rc" = 0 ] && rc=1 ;; esac
    echo "$s $(ts) dns $(classify "$rc" "$out")" >> "$LOG"
}

# Connection opened at the start and kept open: answers whether a defence cuts
# flows that already exist, not only new connects. One line per PONG.
established() {  # name host port
    s=$(ts)
    ( while :; do printf 'PING\r\n' || exit 0; sleep "$INTERVAL"; done ) \
        | nc "$2" "$3" 2>/dev/null \
        | while IFS= read -r line; do
              t=$(ts); echo "$t $t $1 ok" >> "$LOG"
          done
    t=$(ts); echo "$s $t $1 closed" >> "$LOG"
}

t=$(ts); echo "$t $t start ok" >> "$LOG"

if [ -n "$EST" ]; then
    IFS=: read -r en eh ep <<EOF
$EST
EOF
    established "$en" "$eh" "$ep" &
fi

end=$(( $(ts) + DURATION * 100 ))
while [ "$(ts)" -lt "$end" ]; do
    for target in $TARGETS; do
        IFS=: read -r n h p <<EOF
$target
EOF
        probe_tcp "$n" "$h" "$p" &
    done
    [ -n "$DNS_NAME" ] && probe_dns &
    sleep "$INTERVAL"
done
sleep 3
t=$(ts); echo "$t $t end ok" >> "$LOG"
