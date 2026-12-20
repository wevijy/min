# SPDX-License-Identifier: Apache-2.0
# TASK-855: "Data and storage -> By type" shows voice messages and photos
# (run sheet, session 2; plan §3). The PC sends a photo inside a message
# (`min send --image`) and a voice note (`min send --voice`), as the app
# sends them (K3; the PC side: pc_ready in scene.sh); both must be delivered
# (live control), then the rows "Photos" and "Voice messages" must be on the
# screen with one file more each than before the sends ("files: N"), so a
# phone that held photos already does not pass by them. The files are
# generated: a small PNG and an Opus note (ffmpeg, a tone) — random bytes
# named .ogg when ffmpeg is missing.
# --set min_new=1 (files more per kind). Arm: --set min_new=2.
kind_files() {  # role kind -> files of that kind on "By type"; 0 when the row is not there
  open_settings $1 @string/s_data >/dev/null
  # The rows come once the screen has counted the files (its summary line);
  # the "By type" heading is upper-cased on screen and matches no string.
  ui $1 has @string/data_summary_files --timeout 15 >/dev/null
  local n=$(ui $1 rowhas @string/data_kind_$2 @string/data_files_count --timeout 3 --scroll 2 | command grep -oE "[0-9]+'\$" | tr -cd '0-9')
  to_root $1 >/dev/null
  print -r -- ${n:-0}
}
scene_run() {
  local d=$(dir_of A) png=$OUT/stand-855.png ogg=$OUT/stand-855.ogg rc k
  if ! attached A; then skip_rows "нужен телефон" 855-photo-sent 855-voice-sent 855-photos 855-voice; return; fi
  pc_ready 855-photo-sent 855-voice-sent 855-photos 855-voice || return
  python3 - $png <<'PY'
import struct, sys, zlib
w = h = 64
raw = b"".join(b"\x00" + bytes(v for x in range(w) for v in (x * 4, y * 4, 128)) for y in range(h))
chunk = lambda t, b: struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b))
open(sys.argv[1], "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                              + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
PY
  if ! ffmpeg -loglevel error -y -f lavfi -i 'sine=frequency=440:duration=3' -c:a libopus -b:a 16k $ogg 2>/dev/null; then head -c 3000 /dev/urandom > $ogg; fi
  typeset -A before
  for k in photo voice; do before[$k]=$(kind_files A $k); done
  pc_send $d/855-photo.log --image $png --text stand-855 --timeout 120; wait $!; rc=$?
  judge 855-photo-sent $rc eq 0 "min send --image exit code (LXMF proof within 120 s)"
  pc_send $d/855-voice.log --voice $ogg --timeout 120; wait $!; rc=$?
  judge 855-voice-sent $rc eq 0 "min send --voice exit code (LXMF proof within 120 s)"
  for k in photo voice; do
    rc=$(kind_files A $k)
    judge 855-${k/photo/photos} $(( rc - ${before[$k]} )) ge $(cfg min_new 1) "Data and storage -> By type: files of @string/data_kind_$k, ${before[$k]} before the sends, $rc after"
  done
  rm -f $png $ogg
}
