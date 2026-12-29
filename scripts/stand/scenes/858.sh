# SPDX-License-Identifier: Apache-2.0
# TASK-858: deleting photos in "Data and storage" lowers the Photos figure by
# the size the delete showed, and the chat says "Photo removed from this phone"
# (run sheet, session 2; plan §3). Only the stand chat is touched: the delete
# goes through "By chat -> <pc_name>" with Photos alone ticked and the sent
# side off, never through "By type", which takes the photos of every chat —
# the user's own on a personal phone. The PC first sends a photo inside a
# message (`min send --image`, K3; the PC side: pc_ready in scene.sh).
# Sizes are read as the screen shows them (Formatter.formatShortFileSize), so
# the difference is compared within the rounding of the three figures.
# Arm: --set tolerance=-1 (no difference passes).
SIZE_PY='
import re, sys
UNITS = {"b": 1, "б": 1, "kb": 1e3, "кб": 1e3, "mb": 1e6, "мб": 1e6, "gb": 1e9, "гб": 1e9}
def size(text):
    m = re.fullmatch(r"\s*(\d+)(?:[.,](\d+))?\s*([^\d\s]+)\s*", text)
    if not m or m.group(3).lower() not in UNITS:
        return None
    unit = UNITS[m.group(3).lower()]
    frac = m.group(2) or ""
    return float(m.group(1) + "." + (frac or "0")) * unit, unit / 10 ** len(frac)
'
photo_size() {  # role -> "bytes resolution" of the Photos row; "0 0" when the row is gone
  local rows
  # The rows come once the screen has counted the files (its summary line);
  # the "By type" heading is upper-cased on screen and matches no string.
  ui $1 has @string/data_summary_files --timeout 15 >/dev/null
  if ! ui $1 has @string/data_kind_photo --timeout 3 --scroll 2 >/dev/null; then print -r -- "0 0"; return; fi
  rows=$(ui $1 row @string/data_kind_photo)
  python3 -c "$SIZE_PY"'
for line in sys.stdin.read().splitlines():
    got = size(line)
    if got:
        print("%d %d" % got); break' <<< "$rows"
}
scene_run() {
  local d=$(dir_of A) png=$OUT/stand-858.png rc before after shown k
  local items=(858-photo-sent 858-delete 858-figure 858-chat)
  if ! attached A; then skip_rows "нужен телефон" $items; return; fi
  pc_ready $items || return
  python3 -c '
import struct, sys, zlib
w = h = 48
raw = b"".join(b"\x00" + bytes(v for x in range(w) for v in (255 - x * 5, y * 5, 60)) for y in range(h))
c = lambda t, b: struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b))
open(sys.argv[1], "wb").write(b"\x89PNG\r\n\x1a\n" + c(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + c(b"IDAT", zlib.compress(raw)) + c(b"IEND", b""))' $png
  pc_send $d/858-photo.log --image $png --text stand-858 --timeout 120; wait $!; rc=$?
  judge 858-photo-sent $rc eq 0 "min send --image exit code (LXMF proof within 120 s)"
  rm -f $png
  (( rc == 0 )) || { skip_rows "фото не дошло" 858-delete 858-figure 858-chat; return; }
  open_settings A @string/s_data >/dev/null
  before=$(photo_size A)
  if ! ui A tap "$(cfg pc_name)" --scroll 8 --timeout 5 >/dev/null; then
    vrow 858-delete FAIL "нет строки чата" "$(cfg pc_name)" "Data and storage -> By chat"; to_root A >/dev/null; return
  fi
  sleep 1.5
  for k in video voice document other; do
    ui A has @string/data_kind_$k >/dev/null && ui A toggle @string/data_kind_$k off >/dev/null
  done
  ui A toggle @string/data_kind_photo on >/dev/null
  ui A has @string/data_sent_part >/dev/null && ui A toggle @string/data_sent_part off >/dev/null
  ui A dump > $d/858-sheet.txt
  shown=$(python3 -c "$SIZE_PY"'
for line in open(sys.argv[1], encoding="utf-8"):
    m = re.search(r"t=.(?:Delete|Удалить) · ([^\x27\"]+)", line)
    if m and size(m.group(1)):
        print("%d %d" % size(m.group(1))); break' $d/858-sheet.txt)
  if [[ -z $shown ]] || ! ui A tap @string/data_delete_confirm >/dev/null; then
    vrow 858-delete FAIL "кнопка удаления не найдена" "Delete · …" "$d/858-sheet.txt"; to_root A >/dev/null; return
  fi
  vrow 858-delete PASS "${shown%% *} B" "показано" "sheet 'Delete · …' of $(cfg pc_name), Photos only, received only"
  sleep 3
  after=$(photo_size A)
  print -r -- "before=$before after=$after shown=$shown" > $d/858-sizes.txt
  local verdict=$(python3 -c '
import sys
(b, rb), (a, ra), (s, rs) = (map(int, x.split()) for x in sys.argv[1:4])
tol = float(sys.argv[4]) if sys.argv[4] else (rb + ra + rs)
print("%d %d" % (abs((b - a) - s), tol))' "${before:-0 0}" "${after:-0 0}" "$shown" "$(cfg tolerance '')")
  judge 858-figure ${verdict%% *} le ${verdict##* } "|Photos before - after - shown| in B, within the screen's rounding; $d/858-sizes.txt"
  to_root A >/dev/null
  if open_chat A "$(cfg pc_name)" && ui A has @string/chat_photo_freed --timeout 10 >/dev/null; then rc=1; else rc=0; fi
  judge 858-chat $rc eq 1 "chat $(cfg pc_name): @string/chat_photo_freed"
  to_root A >/dev/null
}
