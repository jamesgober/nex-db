# Sums the bytes of each write call in an `strace -y` trace by kind of
# file, for each database, between its mark files.
{
  if (match($0, /nex-db-write-cost-[a-z-]+-[0-9]+\.mark-start/)) {
    db = substr($0, RSTART, RLENGTH); sub(/\.mark-start/, "", db); on[db] = 1; next
  }
  if (match($0, /nex-db-write-cost-[a-z-]+-[0-9]+\.mark-end/)) {
    db = substr($0, RSTART, RLENGTH); sub(/\.mark-end/, "", db); on[db] = 0; next
  }
  if (!match($0, /<[^>]*>/)) next
  path = substr($0, RSTART + 1, RLENGTH - 2)
  if (!match(path, /nex-db-write-cost-[a-z-]+-[0-9]+/)) next
  db = substr(path, RSTART, RLENGTH)
  if (!on[db]) next
  n = $0; sub(/.*= /, "", n); n = n + 0
  if (n <= 0) next
  kind = "other"
  if (path ~ /\/core\/log\//) kind = "commit log"
  else if (path ~ /\/val-[0-9]+\.vlog/) kind = "value files"
  else if (path ~ /MANIFEST/) kind = "store manifests"
  else if (path ~ /\/run-[0-9]+\.sst/) kind = "store runs"
  else if (path ~ /\.wal$/) kind = "other logs"
  else if (path ~ /\.ckpt/) kind = "checkpoints"
  total[db] += n; bytes[db SUBSEP kind] += n
  if (kind == "other") others[db SUBSEP path] += n
}
END {
  for (k in bytes) { split(k, p, SUBSEP); printf "%-40s %-16s %12d B\n", p[1], p[2], bytes[k] }
  for (d in total) printf "%-40s %-16s %12d B\n", d, "TOTAL", total[d]
  print "--- largest other files"
  for (k in others) { split(k, p, SUBSEP); if (others[k] > 1000000) printf "%12d %s\n", others[k], p[2] }
}
