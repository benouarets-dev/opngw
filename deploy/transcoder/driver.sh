#!/bin/sh
# opngw transcoder driver (ADR-0131 §5, §7). Environment:
#   OPNGW_JOB_URL    the job's API, e.g. https://stream.example.com/jobs/<id>
#   OPNGW_JOB_TOKEN  bearer token of the job (only this container has it)
#   OPNGW_JOB_KIND   transcode | download | media
#   OPNGW_JOB_INPUT  the job's JSON (see crates/opngw-control/src/stream/jobs.rs)
#   OPNGW_JOB_CA     optional: PEM of a private CA the job API's certificate comes from
#                    ([hosting.stream] job_ca), trusted besides the public roots
# Every outcome is reported to $OPNGW_JOB_URL/result; the exit code only tells the runner whether
# the driver itself broke.
set -eu

: "${OPNGW_JOB_URL:?}" "${OPNGW_JOB_TOKEN:?}" "${OPNGW_JOB_KIND:?}" "${OPNGW_JOB_INPUT:?}"
WORK=$(mktemp -d)
OUT="$WORK/out"
mkdir -p "$OUT/manifest"
trap 'rm -rf "$WORK"' EXIT
if [ -n "${OPNGW_JOB_CA:-}" ]; then
  cat /etc/ssl/certs/ca-certificates.crt >"$WORK/ca.pem" 2>/dev/null || true
  printf '%s\n' "$OPNGW_JOB_CA" >>"$WORK/ca.pem"
  export CURL_CA_BUNDLE="$WORK/ca.pem"
fi

api() { curl -fsS --retry 3 --retry-delay 2 -H "Authorization: Bearer $OPNGW_JOB_TOKEN" "$@"; }
input() { printf '%s' "$OPNGW_JOB_INPUT" | jq -r "$1"; }
report() { api -X POST -H 'content-type: application/json' --data "$1" "$OPNGW_JOB_URL/result" >/dev/null; }
fail() {
  report "$(jq -cn --arg c "$1" --arg t "$2" '{ok: false, error_code: $c, error_text: $t}')"
  exit 0
}
progress() { api -X POST -H 'content-type: application/json' --data "{\"pct\": $1}" "$OPNGW_JOB_URL/progress" >/dev/null 2>&1 || true; }
put() { api -X PUT -H "content-type: ${3:-application/octet-stream}" --data-binary "@$1" "$OPNGW_JOB_URL/files/$2" >/dev/null; }

# The source (the original, or the clip's source video).
api -o "$WORK/input" "$OPNGW_JOB_URL/input" || fail ERR_FETCH_ORIGIN_ERROR "the original could not be read"
if ! ffprobe -v error -print_format json -show_format -show_streams "$WORK/input" >"$WORK/probe.json" 2>/dev/null; then
  fail ERR_NON_VIDEO "the file is not a video"
fi
VIDEO=$(jq -r '[.streams[] | select(.codec_type == "video" and (.disposition.attached_pic // 0) == 0)] | length' "$WORK/probe.json")
AUDIO=$(jq -r '[.streams[] | select(.codec_type == "audio")] | length' "$WORK/probe.json")
DURATION=$(jq -r '.format.duration // "0"' "$WORK/probe.json")
WIDTH=$(jq -r '[.streams[] | select(.codec_type == "video")][0].width // 0' "$WORK/probe.json")
HEIGHT=$(jq -r '[.streams[] | select(.codec_type == "video")][0].height // 0' "$WORK/probe.json")

# A range of the source (clips, media).
START=$(input '.clip[0] // empty')
END=$(input '.clip[1] // empty')
RANGE=""
if [ -n "$START" ] && [ -n "$END" ]; then
  RANGE="-ss $START -to $END"
  DURATION=$(awk -v s="$START" -v e="$END" -v d="$DURATION" 'BEGIN { if (e > d) e = d; print e - s }')
fi

transcode() {
  [ "$VIDEO" -gt 0 ] || fail ERR_NON_VIDEO "the file has no video stream"
  if awk -v d="$DURATION" 'BEGIN { exit !(d < 0.1) }'; then
    fail ERR_DURATION_TOO_SHORT "the video is shorter than 0.1 seconds"
  fi
  MAX=$(input '.max_duration_seconds // empty')
  if [ -n "$MAX" ] && awk -v d="$DURATION" -v m="$MAX" 'BEGIN { exit !(d > m + 0.5) }'; then
    fail ERR_DURATION_EXCEED_CONSTRAINT "the video is longer than maxDurationSeconds ($MAX)"
  fi
  # The ladder: 240p … 1080p, never above the input (the input's own height if it is smaller).
  RUNGS=""
  for h in 240 360 480 720 1080; do
    [ "$h" -le "$HEIGHT" ] && RUNGS="$RUNGS $h"
  done
  [ -n "$RUNGS" ] || RUNGS=" $((HEIGHT / 2 * 2))"
  COUNT=$(echo $RUNGS | wc -w)
  # Watermark: scaled to a share of the width, placed with padding, with opacity.
  WM=""
  if [ "$(input '.watermark.uid // empty')" != "" ] && api -o "$WORK/wm" "$OPNGW_JOB_URL/watermark"; then
    SCALE=$(input '.watermark.scale // 0.15'); OPACITY=$(input '.watermark.opacity // 1')
    PAD=$(input '.watermark.padding // 0.05'); POS=$(input '.watermark.position // "upperRight"')
    WMW=$(awk -v w="$WIDTH" -v s="$SCALE" 'BEGIN { v = int(w * s / 2) * 2; if (v < 2) v = 2; print v }')
    case "$POS" in
      upperLeft) XY="x=W*$PAD:y=W*$PAD" ;;
      lowerLeft) XY="x=W*$PAD:y=H-h-W*$PAD" ;;
      lowerRight) XY="x=W-w-W*$PAD:y=H-h-W*$PAD" ;;
      center) XY="x=(W-w)/2:y=(H-h)/2" ;;
      *) XY="x=W-w-W*$PAD:y=W*$PAD" ;;
    esac
    WM="-i $WORK/wm"
  fi
  FILTER=""
  if [ -n "$WM" ]; then
    FILTER="[1:v]scale=$WMW:-2,format=rgba,colorchannelmixer=aa=$OPACITY[wm];[0:v][wm]overlay=$XY[base];[base]"
  else
    FILTER="[0:v]"
  fi
  FILTER="${FILTER}split=$COUNT"
  i=0; for h in $RUNGS; do FILTER="$FILTER[v$i]"; i=$((i + 1)); done
  MAPS=""; i=0
  for h in $RUNGS; do
    FILTER="$FILTER;[v$i]scale=-2:$h[o$i]"
    case "$h" in
      240) RATE=400k ;; 360) RATE=800k ;; 480) RATE=1400k ;; 720) RATE=2800k ;; *) RATE=5000k ;;
    esac
    MAPS="$MAPS -map [o$i] -c:v:$i libx264 -b:v:$i $RATE -maxrate:v:$i $RATE -bufsize:v:$i $RATE"
    i=$((i + 1))
  done
  SETS="id=0,streams=v"
  if [ "$AUDIO" -gt 0 ]; then
    MAPS="$MAPS -map 0:a:0 -c:a aac -b:a 128k -ac 2"
    SETS="$SETS id=1,streams=a"
  fi
  # shellcheck disable=SC2086
  ffmpeg -hide_banner -nostdin -loglevel error -y $RANGE -i "$WORK/input" $WM \
    -filter_complex "$FILTER" $MAPS -preset veryfast -profile:v main -pix_fmt yuv420p \
    -g 48 -keyint_min 48 -sc_threshold 0 \
    -f dash -seg_duration 6 -use_template 1 -use_timeline 1 -adaptation_sets "$SETS" \
    -init_seg_name 'init-$RepresentationID$.m4s' -media_seg_name 'chunk-$RepresentationID$-$Number%05d$.m4s' \
    -hls_playlist 1 -hls_master_name video.m3u8 \
    -progress "$WORK/progress" "$OUT/manifest/video.mpd" &
  PID=$!
  while kill -0 "$PID" 2>/dev/null; do
    sleep 5
    DONE=$(grep '^out_time_us=' "$WORK/progress" 2>/dev/null | tail -1 | cut -d= -f2)
    [ -n "$DONE" ] && progress "$(awk -v t="$DONE" -v d="$DURATION" 'BEGIN { p = d > 0 ? t / 1e6 / d * 90 : 0; if (p > 90) p = 90; if (p < 0) p = 0; printf "%.0f", p }')"
  done
  wait "$PID" || fail ERR_MALFORMED_VIDEO "the video could not be decoded"
  # The thumbnail at thumbnail_pct of the duration.
  PCT=$(input '.thumbnail_pct // 0')
  AT=$(awk -v d="$DURATION" -v p="$PCT" -v s="${START:-0}" 'BEGIN { print s + d * p }')
  ffmpeg -hide_banner -nostdin -loglevel error -y -ss "$AT" -i "$WORK/input" -frames:v 1 \
    -vf "scale=-2:min(720\,ih)" -q:v 3 "$OUT/thumbnail.jpg" \
    || ffmpeg -hide_banner -nostdin -loglevel error -y -i "$WORK/input" -frames:v 1 -q:v 3 "$OUT/thumbnail.jpg"
  progress 95
  for f in "$OUT"/manifest/*; do
    name=$(basename "$f")
    case "$name" in
      *.m3u8) type=application/vnd.apple.mpegurl ;; *.mpd) type=application/dash+xml ;;
      *) type=video/iso.segment ;;
    esac
    put "$f" "manifest/$name" "$type" || fail ERR_UNKNOWN "the renditions could not be stored"
  done
  put "$OUT/thumbnail.jpg" thumbnail.jpg image/jpeg || fail ERR_UNKNOWN "the thumbnail could not be stored"
  RENDITIONS=$(printf '%s\n' $RUNGS | jq -cs '.')
  report "$(jq -cn --argjson d "$DURATION" --argjson w "$WIDTH" --argjson h "$HEIGHT" \
    --argjson r "$RENDITIONS" '{ok: true, duration: $d, width: $w, height: $h, renditions: $r}')"
}

download() {
  # shellcheck disable=SC2086
  ffmpeg -hide_banner -nostdin -loglevel error -y $RANGE -i "$WORK/input" -map 0:v:0 -map '0:a:0?' \
    -c:v libx264 -preset veryfast -crf 23 -pix_fmt yuv420p -c:a aac -b:a 128k \
    -movflags +faststart "$OUT/default.mp4" || fail ERR_MALFORMED_VIDEO "the video could not be decoded"
  put "$OUT/default.mp4" downloads/default.mp4 video/mp4 || fail ERR_UNKNOWN "the download could not be stored"
  report '{"ok": true}'
}

# Media Transformations (ADR-0131 §7): mode video | frame | spritesheet | audio.
media() {
  MODE=$(input '.mode // "video"')
  TIME=$(input '.time // 0'); LENGTH=$(input '.duration // empty')
  W=$(input '.width // empty'); H=$(input '.height // empty'); FIT=$(input '.fit // "contain"')
  SCALE=""
  if [ -n "$W" ] || [ -n "$H" ]; then
    W=${W:--2}; H=${H:--2}
    case "$FIT" in
      cover) SCALE="scale=$W:$H:force_original_aspect_ratio=increase,crop=$W:$H" ;;
      scale-down) SCALE="scale='min($W,iw)':'min($H,ih)':force_original_aspect_ratio=decrease" ;;
      *) SCALE="scale=$W:$H:force_original_aspect_ratio=decrease" ;;
    esac
    [ "$W" = -2 ] || [ "$H" = -2 ] && SCALE="scale=$W:$H"
    SCALE="$SCALE,scale=trunc(iw/2)*2:trunc(ih/2)*2"
  fi
  DUR=""; [ -n "$LENGTH" ] && DUR="-t $LENGTH"
  case "$MODE" in
    video)
      AUDIO_ARGS="-c:a aac -b:a 128k"; [ "$(input '.audio // true')" = false ] && AUDIO_ARGS="-an"
      # shellcheck disable=SC2086
      ffmpeg -hide_banner -nostdin -loglevel error -y -ss "$TIME" $DUR -i "$WORK/input" \
        ${SCALE:+-vf "$SCALE"} -c:v libx264 -preset veryfast -crf 23 -pix_fmt yuv420p $AUDIO_ARGS \
        -movflags +faststart "$OUT/media.mp4" || fail 9412 "the input could not be transformed"
      FILE="$OUT/media.mp4"; TYPE=video/mp4 ;;
    frame)
      FORMAT=$(input '.format // "jpg"'); [ "$FORMAT" = png ] || FORMAT=jpg
      ffmpeg -hide_banner -nostdin -loglevel error -y -ss "$TIME" -i "$WORK/input" -frames:v 1 \
        ${SCALE:+-vf "$SCALE"} "$OUT/media.$FORMAT" || fail 9412 "the input could not be transformed"
      FILE="$OUT/media.$FORMAT"; TYPE=image/jpeg; [ "$FORMAT" = png ] && TYPE=image/png ;;
    spritesheet)
      COUNT=$(input '.imageCount // 10'); SPAN=${LENGTH:-$(awk -v d="$DURATION" -v t="$TIME" 'BEGIN { v = d - t; if (v > 60) v = 60; print v }')}
      COLS=$(awk -v n="$COUNT" 'BEGIN { c = int(sqrt(n)); if (c * c < n) c++; print c }')
      ROWS=$(awk -v n="$COUNT" -v c="$COLS" 'BEGIN { r = int(n / c); if (r * c < n) r++; print r }')
      FPS=$(awk -v n="$COUNT" -v s="$SPAN" 'BEGIN { print (s > 0 ? n / s : 1) }')
      ffmpeg -hide_banner -nostdin -loglevel error -y -ss "$TIME" -t "$SPAN" -i "$WORK/input" \
        -vf "fps=$FPS${SCALE:+,$SCALE},tile=${COLS}x${ROWS}" -frames:v 1 "$OUT/media.jpg" \
        || fail 9412 "the input could not be transformed"
      FILE="$OUT/media.jpg"; TYPE=image/jpeg ;;
    audio)
      # shellcheck disable=SC2086
      ffmpeg -hide_banner -nostdin -loglevel error -y -ss "$TIME" $DUR -i "$WORK/input" -vn \
        -c:a aac -b:a 128k -f ipod "$OUT/media.m4a" || fail 9412 "the input has no audio"
      FILE="$OUT/media.m4a"; TYPE=audio/mp4 ;;
    *) fail 9401 "mode must be video, frame, spritesheet or audio" ;;
  esac
  put "$FILE" media/output "$TYPE" || fail 9523 "the output could not be stored"
  report "$(jq -cn --arg t "$TYPE" '{ok: true, content_type: $t}')"
}

case "$OPNGW_JOB_KIND" in
  transcode) transcode ;;
  download) download ;;
  media) media ;;
  *) fail ERR_UNKNOWN "unknown job kind $OPNGW_JOB_KIND" ;;
esac
