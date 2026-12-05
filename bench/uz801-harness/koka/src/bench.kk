module bench

import std/num/int32
import std/num/int64
import std/num/float64
import std/os/env

extern import
  c header-file "bench_ffi.h"

extern now-ns() : ndet int64
  c inline "bench_now_ns(kk_context())"

extern vm-hwm-kib() : ndet int64
  c inline "bench_vm_hwm_kib(kk_context())"

extern ru-maxrss-kib() : ndet int64
  c inline "bench_ru_maxrss_kib(kk_context())"

extern read-file-bytes( path : string ) : ndet string
  c inline "bench_read_file(#1, kk_context())"

inline extern str-byte-len( ^s : string ) : int32
  c inline "bench_str_byte_len(#1, kk_context())"

inline extern str-byte-at( ^s : string, idx : int32 ) : int32
  c inline "bench_str_byte_at(#1, #2, kk_context())"

extern hex64( v : int64 ) : string
  c inline "bench_hex64(#1, kk_context())"

extern fmt-f64( v : float64, prec : int32 ) : string
  c inline "bench_fmt_f64(#1, #2, kk_context())"

val fnv-offset : int64 = -3750763034362895579.int64 // 0xcbf29ce484222325
val fnv-prime  : int64 = 1099511628211.int64        // 0x100000001b3

inline fip fun fnv-byte( h : int64, b : int32 ) : int64
  xor(h, b.int64.and(255.int64)) * fnv-prime

inline fip fun fnv-u64( h : int64, v : int64 ) : int64
  xor(h, v) * fnv-prime

inline fip fun lcg-step( state : int64 ) : int64
  state * 6364136223846793005.int64 + 1442695040888963407.int64

inline fip fun lcg-u32( state : int64 ) : int64
  state.shr(32).and(0xFFFFFFFF.int64)

// ============================================================================
// W2: SSE / JSON Delta Parser (Tail-Recursive Pure Koka + Byte-View FFI)
// ============================================================================

struct w2-stats
  checksum          : int64
  delta-count       : int64
  done-count        : int64
  content-bytes     : int64
  tool-bytes        : int64
  prompt-tokens     : int64
  completion-tokens : int64
  total-tokens      : int64

fip fun hex-val( c : int32 ) : int32
  if c >= 48.int32 && c <= 57.int32 then c - 48.int32
  elif c >= 97.int32 && c <= 102.int32 then c - 87.int32
  elif c >= 65.int32 && c <= 70.int32 then c - 55.int32
  else 0.int32

fun match-key-loop( ^s : string, start : int32, len : int32, ^target : string, i : int32 ) : div bool
  if i >= len then True
  elif str-byte-at(s, start + i) != str-byte-at(target, i) then False
  else match-key-loop(s, start, len, target, i + 1.int32)

fun match-key-at( ^s : string, start : int32, len : int32, ^target : string ) : div bool
  if len != str-byte-len(target) then False
  else match-key-loop(s, start, len, target, 0.int32)

fun key-id( ^s : string, start : int32, len : int32 ) : div int32
  if len == 7.int32 && match-key-at(s, start, len, "content") then 1.int32
  elif len == 9.int32 && match-key-at(s, start, len, "arguments") then 2.int32
  elif len == 4.int32 && match-key-at(s, start, len, "name") then 3.int32
  elif len == 13.int32 && match-key-at(s, start, len, "prompt_tokens") then 4.int32
  elif len == 17.int32 && match-key-at(s, start, len, "completion_tokens") then 5.int32
  elif len == 12.int32 && match-key-at(s, start, len, "total_tokens") then 6.int32
  else 0.int32

fun w2-skip-ws( ^buf : string, p : int32, lim : int32 ) : div int32
  if p >= lim then p
  else
    val c = str-byte-at(buf, p)
    if c == 32.int32 || c == 9.int32 || c == 13.int32 || c == 10.int32 then
      w2-skip-ws(buf, p + 1.int32, lim)
    else p

fun w2-str-skip-loop( ^buf : string, p : int32, lim : int32, start : int32 ) : div (int32, int32, int32)
  if p >= lim then (p, start, 0.int32)
  else
    val c = str-byte-at(buf, p)
    val p1 = p + 1.int32
    if c == 34.int32 then (p1, start, p - start)
    else
      val next-p =
        if c == 92.int32 && p1 < lim then
          val e = str-byte-at(buf, p1)
          val p2 = p1 + 1.int32
          if e == 117.int32 then
            val np = p2 + 4.int32
            if np < lim then np else lim
          else p2
        else p1
      w2-str-skip-loop(buf, next-p, lim, start)

fun w2-parse-string-skip( ^buf : string, p : int32, lim : int32 ) : div (int32, int32, int32)
  if p >= lim || str-byte-at(buf, p) != 34.int32 then (p, p, 0.int32)
  else w2-str-skip-loop(buf, p + 1.int32, lim, p + 1.int32)

fun w2-hex4( ^buf : string, p : int32, lim : int32, k : int32, cp : int32 ) : div (int32, int32)
  if k >= 4.int32 || p >= lim then (p, cp)
  else w2-hex4(buf, p + 1.int32, lim, k + 1.int32, cp.shl(4).or(hex-val(str-byte-at(buf, p))))

fun w2-str-acc-loop( ^buf : string, p : int32, lim : int32, cnt : int64, h : int64 ) : div (int32, int64, int64)
  if p >= lim then (p, cnt, h)
  else
    val c = str-byte-at(buf, p)
    val p1 = p + 1.int32
    if c == 34.int32 then (p1, cnt, h)
    else
      val (np, ncnt, nh) =
        if c == 92.int32 && p1 < lim then
          val e = str-byte-at(buf, p1)
          val p2 = p1 + 1.int32
          if e == 117.int32 then
            val (p3, cp) = w2-hex4(buf, p2, lim, 0.int32, 0.int32)
            if cp <= 0x7F.int32 then (p3, cnt + 1.int64, fnv-byte(h, cp))
            elif cp <= 0x7FF.int32 then
              val h1 = fnv-byte(h, 0xC0.int32.or(cp.shr(6)))
              val h2 = fnv-byte(h1, 0x80.int32.or(cp.and(0x3F.int32)))
              (p3, cnt + 2.int64, h2)
            else
              val h1 = fnv-byte(h, 0xE0.int32.or(cp.shr(12)))
              val h2 = fnv-byte(h1, 0x80.int32.or(cp.shr(6).and(0x3F.int32)))
              val h3 = fnv-byte(h2, 0x80.int32.or(cp.and(0x3F.int32)))
              (p3, cnt + 3.int64, h3)
          else
            val ob =
              if e == 34.int32 then 34.int32
              elif e == 92.int32 then 92.int32
              elif e == 47.int32 then 47.int32
              elif e == 98.int32 then 8.int32
              elif e == 102.int32 then 12.int32
              elif e == 110.int32 then 10.int32
              elif e == 114.int32 then 13.int32
              elif e == 116.int32 then 9.int32
              else e
            (p2, cnt + 1.int64, fnv-byte(h, ob))
        else
          (p1, cnt + 1.int64, fnv-byte(h, c))
      w2-str-acc-loop(buf, np, lim, ncnt, nh)

fun w2-parse-string-acc( ^buf : string, p : int32, lim : int32, h : int64 ) : div (int32, int64, int64)
  if p >= lim || str-byte-at(buf, p) != 34.int32 then (p, 0.int64, h)
  else w2-str-acc-loop(buf, p + 1.int32, lim, 0.int64, h)

fun w2-skip-digits( ^buf : string, p : int32, lim : int32 ) : div int32
  if p >= lim then p
  else
    val c = str-byte-at(buf, p)
    if c >= 48.int32 && c <= 57.int32 then w2-skip-digits(buf, p + 1.int32, lim)
    else p

fun w2-parse-uint( ^buf : string, p : int32, lim : int32, acc : int64 ) : div (int32, int64)
  if p >= lim then (p, acc)
  else
    val c = str-byte-at(buf, p)
    if c >= 48.int32 && c <= 57.int32 then
      w2-parse-uint(buf, p + 1.int32, lim, acc * 10.int64 + (c - 48.int32).int64)
    else (p, acc)

fun w2-parse-number( ^buf : string, p0 : int32, lim : int32 ) : div (int32, int64)
  val (neg, p1) =
    if p0 < lim && str-byte-at(buf, p0) == 45.int32 then (True, p0 + 1.int32)
    else (False, p0)
  val (p2, v) = w2-parse-uint(buf, p1, lim, 0.int64)
  val p3 =
    if p2 < lim && str-byte-at(buf, p2) == 46.int32 then w2-skip-digits(buf, p2 + 1.int32, lim)
    else p2
  val p4 =
    if p3 < lim && (str-byte-at(buf, p3) == 101.int32 || str-byte-at(buf, p3) == 69.int32) then
      val p3a = p3 + 1.int32
      val p3b =
        if p3a < lim && (str-byte-at(buf, p3a) == 43.int32 || str-byte-at(buf, p3a) == 45.int32) then p3a + 1.int32
        else p3a
      w2-skip-digits(buf, p3b, lim)
    else p3
  (p4, (if neg then 0.int64 else v))

fun w2-parse-obj-loop( ^buf : string, p0 : int32, lim : int32, st : w2-stats ) : div (int32, w2-stats)
  val p1 = w2-skip-ws(buf, p0, lim)
  if p1 >= lim then (p1, st)
  else
    val (p2, ks, kl) = w2-parse-string-skip(buf, p1, lim)
    val sub-kid = key-id(buf, ks, kl)
    val p3 = w2-skip-ws(buf, p2, lim)
    val p4 = if p3 < lim && str-byte-at(buf, p3) == 58.int32 then p3 + 1.int32 else p3
    val (p5, st2) = w2-parse-value(buf, p4, lim, sub-kid, st)
    val p6 = w2-skip-ws(buf, p5, lim)
    if p6 < lim && str-byte-at(buf, p6) == 44.int32 then
      w2-parse-obj-loop(buf, p6 + 1.int32, lim, st2)
    else
      val p7 = if p6 < lim && str-byte-at(buf, p6) == 125.int32 then p6 + 1.int32 else p6
      (p7, st2)

fun w2-parse-arr-loop( ^buf : string, p0 : int32, lim : int32, st : w2-stats ) : div (int32, w2-stats)
  if p0 >= lim then (p0, st)
  else
    val (p1, st2) = w2-parse-value(buf, p0, lim, 0.int32, st)
    val p2 = w2-skip-ws(buf, p1, lim)
    if p2 < lim && str-byte-at(buf, p2) == 44.int32 then
      w2-parse-arr-loop(buf, p2 + 1.int32, lim, st2)
    else
      val p3 = if p2 < lim && str-byte-at(buf, p2) == 93.int32 then p2 + 1.int32 else p2
      (p3, st2)

fun w2-parse-value( ^buf : string, p0 : int32, lim : int32, kid : int32, st : w2-stats ) : div (int32, w2-stats)
  val p = w2-skip-ws(buf, p0, lim)
  if p >= lim then (p, st)
  else
    val c = str-byte-at(buf, p)
    if c == 123.int32 then
      val p1 = w2-skip-ws(buf, p + 1.int32, lim)
      if p1 < lim && str-byte-at(buf, p1) == 125.int32 then (p1 + 1.int32, st)
      else w2-parse-obj-loop(buf, p1, lim, st)
    elif c == 91.int32 then
      val p1 = w2-skip-ws(buf, p + 1.int32, lim)
      if p1 < lim && str-byte-at(buf, p1) == 93.int32 then (p1 + 1.int32, st)
      else w2-parse-arr-loop(buf, p1, lim, st)
    elif c == 34.int32 then
      if kid == 1.int32 then
        val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
        val (p1, cnt, h1) = w2-parse-string-acc(buf, p, lim, h0)
        (p1, W2-stats(h1, dc + 1.int64, dn, cb + cnt, tb, pt, ct, tt))
      elif kid == 2.int32 then
        val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
        val (p1, cnt, h1) = w2-parse-string-acc(buf, p, lim, h0)
        (p1, W2-stats(h1, dc + 1.int64, dn, cb, tb + cnt, pt, ct, tt))
      elif kid == 3.int32 then
        val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
        val (p1, cnt, h1) = w2-parse-string-acc(buf, p, lim, h0)
        (p1, W2-stats(h1, dc, dn, cb, tb + cnt, pt, ct, tt))
      else
        val (p1, _, _) = w2-parse-string-skip(buf, p, lim)
        (p1, st)
    elif c == 45.int32 || (c >= 48.int32 && c <= 57.int32) then
      val (p1, v) = w2-parse-number(buf, p, lim)
      if kid == 4.int32 then
        val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
        (p1, W2-stats(h0, dc, dn, cb, tb, pt + v, ct, tt))
      elif kid == 5.int32 then
        val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
        (p1, W2-stats(h0, dc, dn, cb, tb, pt, ct + v, tt))
      elif kid == 6.int32 then
        val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
        (p1, W2-stats(h0, dc, dn, cb, tb, pt, ct, tt + v))
      else (p1, st)
    elif c == 116.int32 && lim - p >= 4.int32 then (p + 4.int32, st)
    elif c == 102.int32 && lim - p >= 5.int32 then (p + 5.int32, st)
    elif c == 110.int32 && lim - p >= 4.int32 then (p + 4.int32, st)
    else (p + 1.int32, st)

fun w2-find-nl( ^buf : string, p : int32, n : int32 ) : div int32
  if p >= n || str-byte-at(buf, p) == 10.int32 then p
  else w2-find-nl(buf, p + 1.int32, n)

fun w2-lines-loop( ^buf : string, pos : int32, n : int32, st : w2-stats ) : div w2-stats
  if pos >= n then st
  else
    val nl = w2-find-nl(buf, pos, n)
    val line-end = if nl > pos && str-byte-at(buf, nl - 1.int32) == 13.int32 then nl - 1.int32 else nl
    val next-pos = if nl < n then nl + 1.int32 else n
    val line-len = line-end - pos
    val st-next =
      if line-len > 0.int32 && str-byte-at(buf, pos) != 58.int32 && line-len >= 6.int32 && match-key-at(buf, pos, 6.int32, "data: ") then
        val ps = pos + 6.int32
        val pl = line-end - ps
        if pl == 6.int32 && match-key-at(buf, ps, 6.int32, "[DONE]") then
          val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
          W2-stats(h0, dc, dn + 1.int64, cb, tb, pt, ct, tt)
        else
          val (_, st2) = w2-parse-value(buf, ps, line-end, 0.int32, st)
          st2
      else st
    w2-lines-loop(buf, next-pos, n, st-next)

fun run-w2-once( ^buf : string ) : div w2-stats
  val n = str-byte-len(buf)
  w2-lines-loop(buf, 0.int32, n, W2-stats(fnv-offset, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64))

// Pure stdlib sslice variant of W2 (zero FFI in parser) using tail recursion
fun s-skip-ws( sl : sslice ) : div sslice
  match sl.next
    Nothing -> sl
    Just((c, rest)) ->
      if c == ' ' || c == '\t' || c == '\r' || c == '\n' then s-skip-ws(rest)
      else sl

fun s-hex4( sl : sslice, k : int32, cp : int32 ) : div (sslice, int32)
  if k >= 4.int32 then (sl, cp)
  else
    match sl.next
      Nothing -> (sl, cp)
      Just((hc, rest)) -> s-hex4(rest, k + 1.int32, cp.shl(4).or(hex-val(hc.int.int32)))

fun s-str-loop( sl : sslice, acc : bool, cnt : int64, h : int64 ) : div (sslice, int64, int64)
  match sl.next
    Nothing -> (sl, cnt, h)
    Just((c, rest)) ->
      if c == '"' then (rest, cnt, h)
      else
        val (nsl, ncnt, nh) =
          if c == '\\' then
            match rest.next
              Nothing -> (rest, cnt, h)
              Just((e, rest2)) ->
                if e == 'u' then
                  val (rest3, cp) = s-hex4(rest2, 0.int32, 0.int32)
                  if !acc then (rest3, cnt, h)
                  elif cp <= 0x7F.int32 then (rest3, cnt + 1.int64, fnv-byte(h, cp))
                  elif cp <= 0x7FF.int32 then
                    val h1 = fnv-byte(h, 0xC0.int32.or(cp.shr(6)))
                    val h2 = fnv-byte(h1, 0x80.int32.or(cp.and(0x3F.int32)))
                    (rest3, cnt + 2.int64, h2)
                  else
                    val h1 = fnv-byte(h, 0xE0.int32.or(cp.shr(12)))
                    val h2 = fnv-byte(h1, 0x80.int32.or(cp.shr(6).and(0x3F.int32)))
                    val h3 = fnv-byte(h2, 0x80.int32.or(cp.and(0x3F.int32)))
                    (rest3, cnt + 3.int64, h3)
                elif acc then
                  val ob =
                    if e == '"' then 34.int32
                    elif e == '\\' then 92.int32
                    elif e == '/' then 47.int32
                    elif e == 'b' then 8.int32
                    elif e == 'f' then 12.int32
                    elif e == 'n' then 10.int32
                    elif e == 'r' then 13.int32
                    elif e == 't' then 9.int32
                    else e.int.int32
                  (rest2, cnt + 1.int64, fnv-byte(h, ob))
                else (rest2, cnt, h)
          elif acc then (rest, cnt + 1.int64, fnv-byte(h, c.int.int32))
          else (rest, cnt, h)
        s-str-loop(nsl, acc, ncnt, nh)

fun s-parse-str-acc( sl0 : sslice, acc : bool, h0 : int64 ) : div (sslice, int64, int64)
  match sl0.next
    Just(('"', sl1)) -> s-str-loop(sl1, acc, 0.int64, h0)
    _ -> (sl0, 0.int64, h0)

fun s-key-loop( sl : sslice, acc : list<char> ) : div (sslice, string)
  match sl.next
    Nothing -> (sl, acc.reverse.string)
    Just((c, rest)) ->
      if c == '"' then (rest, acc.reverse.string)
      else s-key-loop(rest, Cons(c, acc))

fun s-parse-key( sl0 : sslice ) : div (sslice, string)
  match sl0.next
    Just(('"', sl1)) -> s-key-loop(sl1, Nil)
    _ -> (sl0, "")

fun s-skip-digits( sl : sslice ) : div sslice
  match sl.next
    Just((c, r)) | c >= '0' && c <= '9' -> s-skip-digits(r)
    _ -> sl

fun s-uint-loop( sl : sslice, acc : int64 ) : div (sslice, int64)
  match sl.next
    Just((c, r)) | c >= '0' && c <= '9' -> s-uint-loop(r, acc * 10.int64 + (c.int - 48).int64)
    _ -> (sl, acc)

fun s-parse-num( sl0 : sslice ) : div (sslice, int64)
  val (neg, sl1) =
    match sl0.next
      Just(('-', r)) -> (True, r)
      _ -> (False, sl0)
  val (sl2, v) = s-uint-loop(sl1, 0.int64)
  val sl3 =
    match sl2.next
      Just(('.', r)) -> s-skip-digits(r)
      _ -> sl2
  (sl3, (if neg then 0.int64 else v))

fun s-obj-loop( sl0 : sslice, st : w2-stats ) : div (sslice, w2-stats)
  val sl1 = s-skip-ws(sl0)
  val (sl2, k) = s-parse-key(sl1)
  val sl3 = s-skip-ws(sl2)
  val sl4 =
    match sl3.next
      Just((':', r)) -> r
      _ -> sl3
  val (sl5, st2) = s-parse-val(sl4, k, st)
  val sl6 = s-skip-ws(sl5)
  match sl6.next
    Just((',', r)) -> s-obj-loop(r, st2)
    Just(('}', r)) -> (r, st2)
    _ -> (sl6, st2)

fun s-arr-loop( sl0 : sslice, st : w2-stats ) : div (sslice, w2-stats)
  val (sl1, st2) = s-parse-val(sl0, "", st)
  val sl2 = s-skip-ws(sl1)
  match sl2.next
    Just((',', r)) -> s-arr-loop(r, st2)
    Just((']', r)) -> (r, st2)
    _ -> (sl2, st2)

fun s-parse-val( sl0 : sslice, key : string, st : w2-stats ) : div (sslice, w2-stats)
  val sl = s-skip-ws(sl0)
  match sl.next
    Nothing -> (sl, st)
    Just((c, rest)) ->
      if c == '{' then
        val r1 = s-skip-ws(rest)
        match r1.next
          Just(('}', r2)) -> (r2, st)
          _ -> s-obj-loop(r1, st)
      elif c == '[' then
        val r1 = s-skip-ws(rest)
        match r1.next
          Just((']', r2)) -> (r2, st)
          _ -> s-arr-loop(r1, st)
      elif c == '"' then
        if key == "content" then
          val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
          val (sl1, cnt, h1) = s-parse-str-acc(sl, True, h0)
          (sl1, W2-stats(h1, dc + 1.int64, dn, cb + cnt, tb, pt, ct, tt))
        elif key == "arguments" then
          val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
          val (sl1, cnt, h1) = s-parse-str-acc(sl, True, h0)
          (sl1, W2-stats(h1, dc + 1.int64, dn, cb, tb + cnt, pt, ct, tt))
        elif key == "name" then
          val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
          val (sl1, cnt, h1) = s-parse-str-acc(sl, True, h0)
          (sl1, W2-stats(h1, dc, dn, cb, tb + cnt, pt, ct, tt))
        else
          val (sl1, _, _) = s-parse-str-acc(sl, False, 0.int64)
          (sl1, st)
      elif c == '-' || (c >= '0' && c <= '9') then
        val (sl1, v) = s-parse-num(sl)
        if key == "prompt_tokens" then
          val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
          (sl1, W2-stats(h0, dc, dn, cb, tb, pt + v, ct, tt))
        elif key == "completion_tokens" then
          val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
          (sl1, W2-stats(h0, dc, dn, cb, tb, pt, ct + v, tt))
        elif key == "total_tokens" then
          val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
          (sl1, W2-stats(h0, dc, dn, cb, tb, pt, ct, tt + v))
        else (sl1, st)
      elif c == 't' then (sl.advance(4), st)
      elif c == 'f' then (sl.advance(5), st)
      elif c == 'n' then (sl.advance(4), st)
      else (rest, st)

fun s-skip-to-nl( sl : sslice ) : div sslice
  match sl.next
    Nothing -> sl
    Just((c, r)) -> if c == '\n' then r else s-skip-to-nl(r)

fun s-match-prefix( sl : sslice, pre : sslice ) : div maybe<sslice>
  match pre.next
    Nothing -> Just(sl)
    Just((pc, prest)) ->
      match sl.next
        Just((sc, srest)) | sc == pc -> s-match-prefix(srest, prest)
        _ -> Nothing

fun s-lines-loop( sl : sslice, st : w2-stats ) : div w2-stats
  match sl.next
    Nothing -> st
    Just((c, rest)) ->
      val (nsl, nst) =
        if c == '\n' || c == '\r' then (rest, st)
        elif c == ':' then (s-skip-to-nl(rest), st)
        else
          match s-match-prefix(sl, "data: ".slice)
            Just(after-data) ->
              match s-match-prefix(after-data, "[DONE]".slice)
                Just(after-done) ->
                  val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
                  (s-skip-to-nl(after-done), W2-stats(h0, dc, dn + 1.int64, cb, tb, pt, ct, tt))
                Nothing ->
                  val (after-val, st2) = s-parse-val(after-data, "", st)
                  (s-skip-to-nl(after-val), st2)
            Nothing -> (s-skip-to-nl(rest), st)
      s-lines-loop(nsl, nst)

fun run-w2-sslice( buf : string ) : div w2-stats
  s-lines-loop(buf.slice, W2-stats(fnv-offset, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64))

fun finalize-w2-hash( st : w2-stats ) : int64
  val W2-stats(h0, dc, dn, cb, tb, pt, ct, tt) = st
  var h := h0
  h := fnv-u64(h, dc)
  h := fnv-u64(h, dn)
  h := fnv-u64(h, cb)
  h := fnv-u64(h, tb)
  h := fnv-u64(h, pt)
  h := fnv-u64(h, ct)
  h := fnv-u64(h, tt)
  h

fun bench-w2( sse-path : string, iters : int, use-sslice : bool ) : <ndet,console,div> ()
  val data = read-file-bytes(sse-path)
  val nbytes = str-byte-len(data).int
  if nbytes == 0 then
    println("W2 error: cannot open " ++ sse-path)
  else
    var first-hash := 0.int64
    var min-ns := 9223372036854775807.int64
    var last-st := W2-stats(0.int64, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64, 0.int64)
    val total-t0 = now-ns()
    var i := 0
    while { i < iters }
      val t0 = now-ns()
      val st = if use-sslice then run-w2-sslice(data) else run-w2-once(data)
      val t1 = now-ns()
      val dt = t1 - t0
      if dt < min-ns then min-ns := dt
      val h = finalize-w2-hash(st)
      if i == 0 then first-hash := h
      last-st := st
      i := i + 1
    val total-t1 = now-ns()
    val total-ms = (total-t1 - total-t0).int.float64 / 1000000.0
    val avg-ms = total-ms / iters.float64
    val min-ms = min-ns.int.float64 / 1000000.0
    val mib-s = ((nbytes * iters).float64 / (1024.0 * 1024.0)) / (total-ms / 1000.0)
    val tag = if use-sslice then "koka-sslice" else "koka"
    println(
      "W2 lang=" ++ tag ++
      " iters=" ++ iters.show ++
      " bytes=" ++ nbytes.show ++
      " total_ms=" ++ fmt-f64(total-ms, 3.int32) ++
      " avg_ms=" ++ fmt-f64(avg-ms, 3.int32) ++
      " min_ms=" ++ fmt-f64(min-ms, 3.int32) ++
      " mib_s=" ++ fmt-f64(mib-s, 2.int32) ++
      " deltas=" ++ last-st.delta-count.show ++
      " done=" ++ last-st.done-count.show ++
      " content_bytes=" ++ last-st.content-bytes.show ++
      " tool_bytes=" ++ last-st.tool-bytes.show ++
      " prompt_tok=" ++ last-st.prompt-tokens.show ++
      " comp_tok=" ++ last-st.completion-tokens.show ++
      " total_tok=" ++ last-st.total-tokens.show ++
      " checksum=" ++ hex64(first-hash) ++
      " vmhwm_kib=" ++ vm-hwm-kib().show ++
      " rumaxrss_kib=" ++ ru-maxrss-kib().show
    )

// ============================================================================
// W3: TUI 120x40 Cell-Grid Diff & ANSI Renderer (Tail-Recursive Loops)
// ============================================================================

fip fun fg-pal( idx : int32 ) : int32
  if idx == 0.int32 then 0xe6e6e6.int32
  elif idx == 1.int32 then 0x61afef.int32
  elif idx == 2.int32 then 0x98c379.int32
  elif idx == 3.int32 then 0xe5c07b.int32
  elif idx == 4.int32 then 0xc678dd.int32
  else 0x56b6c2.int32

val bg-pal0 : int32 = 0x101014.int32
val bg-pal1 : int32 = 0x1e222a.int32

inline fip fun pack-lo( ch : int32, fg : int32 ) : int32
  fg.shl(8).or(ch.and(0xFF.int32))

inline fip fun pack-hi( attr : int32, bg : int32 ) : int32
  bg.shl(8).or(attr.and(0xFF.int32))

fip fun status-prefix-byte( c : int32 ) : int32
  if c == 0.int32 then 80.int32
  elif c == 1.int32 then 83.int32
  elif c == 2.int32 then 73.int32
  elif c == 3.int32 then 32.int32
  elif c == 4.int32 then 85.int32
  elif c == 5.int32 then 90.int32
  elif c == 6.int32 then 56.int32
  elif c == 7.int32 then 48.int32
  elif c == 8.int32 then 49.int32
  elif c == 9.int32 then 32.int32
  elif c == 10.int32 then 70.int32
  elif c == 11.int32 then 82.int32
  elif c == 12.int32 then 65.int32
  elif c == 13.int32 then 77.int32
  elif c == 14.int32 then 69.int32
  else 32.int32

fip fun tok-label-byte( c : int32 ) : int32
  if c == 0.int32 then 32.int32
  elif c == 1.int32 then 84.int32
  elif c == 2.int32 then 79.int32
  elif c == 3.int32 then 75.int32
  else 32.int32

fip fun spinner-byte( i : int32 ) : int32
  if i == 0.int32 then 45.int32
  elif i == 1.int32 then 92.int32
  elif i == 2.int32 then 124.int32
  else 47.int32

fip fun header-prefix-byte( c : int32 ) : int32
  if c == 0.int32 then 83.int32
  elif c == 1.int32 then 69.int32
  elif c == 2.int32 then 83.int32
  elif c == 3.int32 then 83.int32
  elif c == 4.int32 then 73.int32
  elif c == 5.int32 then 79.int32
  elif c == 6.int32 then 78.int32
  else 32.int32

// Direct unboxed int32 vector read/write (avoids kk_ref_vector_assign_borrow integer boxing)
inline extern vec32-get( ^v : vector<int32>, idx : int32 ) : int32
  c inline "kk_int32_unbox(kk_vector_at_borrow(#1, (kk_ssize_t)#2, kk_context()), KK_BORROWED, kk_context())"

inline extern vec32-set( ^v : vector<int32>, idx : int32, x : int32 ) : ()
  c inline "(kk_vector_buf_borrow(#1, NULL, kk_context())[(kk_ssize_t)#2] = kk_int32_box(#3, kk_context()), kk_Unit)"

fun w3-scroll-cols( ^curr-lo : vector<int32>, ^curr-hi : vector<int32>, dst-row : int32, src-row : int32, col : int32 ) : div ()
  if col >= 118.int32 then ()
  else
    vec32-set(curr-lo, dst-row + col, vec32-get(curr-lo, src-row + col))
    vec32-set(curr-hi, dst-row + col, vec32-get(curr-hi, src-row + col))
    w3-scroll-cols(curr-lo, curr-hi, dst-row, src-row, col + 1.int32)

fun w3-scroll-rows( ^curr-lo : vector<int32>, ^curr-hi : vector<int32>, r : int32 ) : div ()
  if r > 30.int32 then ()
  else
    w3-scroll-cols(curr-lo, curr-hi, r * 120.int32, (r + 1.int32) * 120.int32, 2.int32)
    w3-scroll-rows(curr-lo, curr-hi, r + 1.int32)

fun w3-gen-row31( ^curr-lo : vector<int32>, ^curr-hi : vector<int32>, f : int32, col : int32, rng : int64 ) : div int64
  if col >= 118.int32 then rng
  else
    val rng1 = lcg-step(rng)
    val rv = lcg-u32(rng1)
    val ch = if (col % 7.int32) == 0.int32 then 32.int32 else (33.int64 + (rv % 90.int64)).int32
    val span-id = ((col + f) / 24.int32).and(3.int32)
    val fg = fg-pal(((col / 19.int32) + f) % 6.int32)
    val attr = if span-id == 0.int32 then 1.int32 elif span-id == 2.int32 then 4.int32 else 0.int32
    val idx = 3720.int32 + col // 31 * 120
    vec32-set(curr-lo, idx, pack-lo(ch, fg))
    vec32-set(curr-hi, idx, pack-hi(attr, bg-pal0))
    w3-gen-row31(curr-lo, curr-hi, f, col + 1.int32, rng1)

fun w3-gen-sparse( ^curr-lo : vector<int32>, ^curr-hi : vector<int32>, f : int32, col : int32, end-c : int32, rng : int64 ) : div int64
  if col >= end-c then rng
  else
    val rng1 = lcg-step(rng)
    val ch = (33.int64 + (lcg-u32(rng1) % 90.int64)).int32
    val fg = fg-pal((f + col) % 6.int32)
    val attr = if (col % 5.int32) == 0.int32 then 1.int32 else 0.int32
    val idx = 3720.int32 + col
    vec32-set(curr-lo, idx, pack-lo(ch, fg))
    vec32-set(curr-hi, idx, pack-hi(attr, bg-pal0))
    w3-gen-sparse(curr-lo, curr-hi, f, col + 1.int32, end-c, rng1)

fun w3-status-bar( ^curr-lo : vector<int32>, ^curr-hi : vector<int32>, f : int32, tok : int32, col : int32 ) : div ()
  if col >= 120.int32 then ()
  else
    val ch =
      if col < 16.int32 then status-prefix-byte(col)
      elif col == 16.int32 then 48.int32 + ((f / 1000.int32) % 10.int32)
      elif col == 17.int32 then 48.int32 + ((f / 100.int32) % 10.int32)
      elif col == 18.int32 then 48.int32 + ((f / 10.int32) % 10.int32)
      elif col == 19.int32 then 48.int32 + (f % 10.int32)
      elif col >= 20.int32 && col < 25.int32 then tok-label-byte(col - 20.int32)
      elif col == 25.int32 then 48.int32 + ((tok / 100000.int32) % 10.int32)
      elif col == 26.int32 then 48.int32 + ((tok / 10000.int32) % 10.int32)
      elif col == 27.int32 then 48.int32 + ((tok / 1000.int32) % 10.int32)
      elif col == 28.int32 then 48.int32 + ((tok / 100.int32) % 10.int32)
      elif col == 29.int32 then 48.int32 + ((tok / 10.int32) % 10.int32)
      elif col == 30.int32 then 48.int32 + (tok % 10.int32)
      elif col == 32.int32 then spinner-byte(f.and(3.int32))
      else 32.int32
    val idx = 4680.int32 + col // 39 * 120
    vec32-set(curr-lo, idx, pack-lo(ch, 0xe5c07b.int32))
    vec32-set(curr-hi, idx, pack-hi(1.int32, bg-pal1))
    w3-status-bar(curr-lo, curr-hi, f, tok, col + 1.int32)

fun w3-header-bar( ^curr-lo : vector<int32>, ^curr-hi : vector<int32>, s : int32, col : int32 ) : div ()
  if col >= 120.int32 then ()
  else
    val ch =
      if col < 8.int32 then header-prefix-byte(col)
      elif col == 8.int32 then 48.int32 + ((s / 1000.int32) % 10.int32)
      elif col == 9.int32 then 48.int32 + ((s / 100.int32) % 10.int32)
      elif col == 10.int32 then 48.int32 + ((s / 10.int32) % 10.int32)
      elif col == 11.int32 then 48.int32 + (s % 10.int32)
      elif col == 12.int32 then 32.int32
      else 45.int32
    vec32-set(curr-lo, col, pack-lo(ch, 0x56b6c2.int32))
    vec32-set(curr-hi, col, pack-hi(2.int32, bg-pal1))
    w3-header-bar(curr-lo, curr-hi, s, col + 1.int32)

fun w3-push-dec( ^out : vector<int32>, len : int32, v : int32 ) : int32
  if v >= 100.int32 then
    val q = v / 100.int32
    val r = v % 100.int32
    vec32-set(out, len, 48.int32 + q)
    vec32-set(out, len + 1.int32, 48.int32 + (r / 10.int32))
    vec32-set(out, len + 2.int32, 48.int32 + (r % 10.int32))
    len + 3.int32
  elif v >= 10.int32 then
    vec32-set(out, len, 48.int32 + (v / 10.int32))
    vec32-set(out, len + 1.int32, 48.int32 + (v % 10.int32))
    len + 2.int32
  else
    vec32-set(out, len, 48.int32 + v)
    len + 1.int32

fun w3-emit-sgr( ^out : vector<int32>, len0 : int32, fg : int32, bg : int32, attr : int32 ) : int32
  vec32-set(out, len0, 27.int32)
  vec32-set(out, len0 + 1.int32, 91.int32)
  vec32-set(out, len0 + 2.int32, 48.int32)
  val l1 =
    if attr.and(1.int32) != 0.int32 then
      vec32-set(out, len0 + 3.int32, 59.int32)
      vec32-set(out, len0 + 4.int32, 49.int32)
      len0 + 5.int32
    else len0 + 3.int32
  val l2 =
    if attr.and(4.int32) != 0.int32 then
      vec32-set(out, l1, 59.int32)
      vec32-set(out, l1 + 1.int32, 51.int32)
      l1 + 2.int32
    else l1
  val l3 =
    if attr.and(2.int32) != 0.int32 then
      vec32-set(out, l2, 59.int32)
      vec32-set(out, l2 + 1.int32, 52.int32)
      l2 + 2.int32
    else l2
  vec32-set(out, l3, 59.int32)
  vec32-set(out, l3 + 1.int32, 51.int32)
  vec32-set(out, l3 + 2.int32, 56.int32)
  vec32-set(out, l3 + 3.int32, 59.int32)
  vec32-set(out, l3 + 4.int32, 50.int32)
  vec32-set(out, l3 + 5.int32, 59.int32)
  val l4 = w3-push-dec(out, l3 + 6.int32, fg.shr(16).and(0xFF.int32))
  vec32-set(out, l4, 59.int32)
  val l5 = w3-push-dec(out, l4 + 1.int32, fg.shr(8).and(0xFF.int32))
  vec32-set(out, l5, 59.int32)
  val l6 = w3-push-dec(out, l5 + 1.int32, fg.and(0xFF.int32))
  vec32-set(out, l6, 59.int32)
  vec32-set(out, l6 + 1.int32, 52.int32)
  vec32-set(out, l6 + 2.int32, 56.int32)
  vec32-set(out, l6 + 3.int32, 59.int32)
  vec32-set(out, l6 + 4.int32, 50.int32)
  vec32-set(out, l6 + 5.int32, 59.int32)
  val l7 = w3-push-dec(out, l6 + 6.int32, bg.shr(16).and(0xFF.int32))
  vec32-set(out, l7, 59.int32)
  val l8 = w3-push-dec(out, l7 + 1.int32, bg.shr(8).and(0xFF.int32))
  vec32-set(out, l8, 59.int32)
  val l9 = w3-push-dec(out, l8 + 1.int32, bg.and(0xFF.int32))
  vec32-set(out, l9, 109.int32)
  l9 + 1.int32

struct diff-state
  ds-olen  : int32
  ds-dirty : int64
  ds-cr    : int32
  ds-cc    : int32
  ds-fg    : int32
  ds-bg    : int32
  ds-attr  : int32

fun w3-diff-row(
  ^prev-lo : vector<int32>, ^prev-hi : vector<int32>,
  ^curr-lo : vector<int32>, ^curr-hi : vector<int32>,
  ^out : vector<int32>,
  r : int32, col : int32, idx : int32,
  ds : diff-state
) : div diff-state
  if col >= 120.int32 then ds
  else
    val nlo = vec32-get(curr-lo, idx)
    val nhi = vec32-get(curr-hi, idx)
    val ds-next =
      if nlo == vec32-get(prev-lo, idx) && nhi == vec32-get(prev-hi, idx) then ds
      else
        val Diff-state(olen, dirty, cur-r, cur-c, cur-fg, cur-bg, cur-attr) = ds
        vec32-set(prev-lo, idx, nlo)
        vec32-set(prev-hi, idx, nhi)
        val l1 =
          if cur-r != r || cur-c != col then
            vec32-set(out, olen, 27.int32)
            vec32-set(out, olen + 1.int32, 91.int32)
            val la = w3-push-dec(out, olen + 2.int32, r + 1.int32)
            vec32-set(out, la, 59.int32)
            val lb = w3-push-dec(out, la + 1.int32, col + 1.int32)
            vec32-set(out, lb, 72.int32)
            lb + 1.int32
          else olen
        val ch = nlo.and(0xFF.int32)
        val fg = nlo.shr(8)
        val attr = nhi.and(0xFF.int32)
        val bg = nhi.shr(8)
        val (l2, nfg, nbg, nattr) =
          if fg != cur-fg || bg != cur-bg || attr != cur-attr then
            (w3-emit-sgr(out, l1, fg, bg, attr), fg, bg, attr)
          else (l1, cur-fg, cur-bg, cur-attr)
        vec32-set(out, l2, ch)
        Diff-state(l2 + 1.int32, dirty + 1.int64, r, col + 1.int32, nfg, nbg, nattr)
    w3-diff-row(prev-lo, prev-hi, curr-lo, curr-hi, out, r, col + 1.int32, idx + 1.int32, ds-next)

fun w3-diff-rows(
  ^prev-lo : vector<int32>, ^prev-hi : vector<int32>,
  ^curr-lo : vector<int32>, ^curr-hi : vector<int32>,
  ^out : vector<int32>,
  r : int32, ds : diff-state
) : div diff-state
  if r >= 40.int32 then ds
  else
    val ds1 = w3-diff-row(prev-lo, prev-hi, curr-lo, curr-hi, out, r, 0.int32, r * 120.int32, ds)
    w3-diff-rows(prev-lo, prev-hi, curr-lo, curr-hi, out, r + 1.int32, ds1)

fun w3-hash-out( ^out : vector<int32>, bi : int32, olen : int32, h : int64 ) : div int64
  if bi >= olen then h
  else w3-hash-out(out, bi + 1.int32, olen, fnv-byte(h, vec32-get(out, bi)))

fun w3-frames-loop(
  ^prev-lo : vector<int32>, ^prev-hi : vector<int32>,
  ^curr-lo : vector<int32>, ^curr-hi : vector<int32>,
  ^out : vector<int32>,
  f : int32, rng : int64, checksum : int64, total-bytes : int64, total-dirty : int64
) : div (int64, int64, int64)
  if f >= 1000.int32 then (checksum, total-bytes, total-dirty)
  else
    val rng1 =
      if f.and(3.int32) == 0.int32 then
        w3-scroll-rows(curr-lo, curr-hi, 2.int32)
        w3-gen-row31(curr-lo, curr-hi, f, 2.int32, rng)
      else
        val start-c = 2.int32 + ((f * 17.int32) % 90.int32)
        val rng-a = lcg-step(rng)
        val cnt = 12.int32 + (lcg-u32(rng-a) % 25.int64).int32
        val end-c = if start-c + cnt > 118.int32 then 118.int32 else start-c + cnt
        w3-gen-sparse(curr-lo, curr-hi, f, start-c, end-c, rng-a)
    w3-status-bar(curr-lo, curr-hi, f, f * 13.int32 + 7.int32, 0.int32)
    if (f % 10.int32) == 0.int32 then
      w3-header-bar(curr-lo, curr-hi, f / 10.int32, 0.int32)
    val ds-end = w3-diff-rows(
      prev-lo, prev-hi, curr-lo, curr-hi, out,
      0.int32,
      Diff-state(0.int32, total-dirty, -1.int32, -1.int32, -1.int32, -1.int32, -1.int32)
    )
    val olen = ds-end.ds-olen
    val dirty1 = ds-end.ds-dirty
    val h1 = w3-hash-out(out, 0.int32, olen, checksum)
    w3-frames-loop(prev-lo, prev-hi, curr-lo, curr-hi, out, f + 1.int32, rng1, h1, total-bytes + olen.int64, dirty1)

fun bench-w3() : <ndet,console,div> ()
  val init-lo = pack-lo(32.int32, 0xcccccc.int32)
  val init-hi = pack-hi(0.int32, bg-pal0)
  val prev-lo = vector(4800, init-lo)
  val prev-hi = vector(4800, init-hi)
  val curr-lo = vector(4800, init-lo)
  val curr-hi = vector(4800, init-hi)
  val out-buf = vector(262144, 0.int32)

  val t0 = now-ns()
  val (checksum, total-bytes, total-dirty) = w3-frames-loop(
    prev-lo, prev-hi, curr-lo, curr-hi, out-buf,
    0.int32, -7046029254386353131.int64, fnv-offset, 0.int64, 0.int64
  )
  val t1 = now-ns()

  val total-ms = (t1 - t0).int.float64 / 1000000.0
  val avg-ms = total-ms / 1000.0
  val fps = 1000.0 / (total-ms / 1000.0)
  println(
    "W3 lang=koka frames=1000" ++
    " total_ms=" ++ fmt-f64(total-ms, 3.int32) ++
    " avg_ms=" ++ fmt-f64(avg-ms, 4.int32) ++
    " fps=" ++ fmt-f64(fps, 1.int32) ++
    " emitted_bytes=" ++ total-bytes.show ++
    " dirty_cells=" ++ total-dirty.show ++
    " checksum=" ++ hex64(checksum) ++
    " vmhwm_kib=" ++ vm-hwm-kib().show ++
    " rumaxrss_kib=" ++ ru-maxrss-kib().show
  )

// ============================================================================
// W4: Persistent CRDT / Turn-Tree AVL Transitions (Pure Immutable + Perceus FBIP)
// ============================================================================

type avl
  Empty
  Node(
    height : int32,
    key    : int64,
    seq    : int64,
    role   : int32,
    tokens : int64,
    hash   : int64,
    left   : avl,
    right  : avl
  )

inline fip fun avl-height( ^t : avl ) : int32
  match t
    Empty -> 0.int32
    Node(h, _, _, _, _, _, _, _) -> h

inline fip fun max32( a : int32, b : int32 ) : int32
  if a > b then a else b

fun make-node( k : int64, seq : int64, role : int32, tok : int64, hsh : int64, l : avl, r : avl ) : avl
  val h = 1.int32 + max32(avl-height(l), avl-height(r))
  Node(h, k, seq, role, tok, hsh, l, r)

fun avl-balance-node( k : int64, seq : int64, role : int32, tok : int64, hsh : int64, l : avl, r : avl ) : avl
  val bf = avl-height(l) - avl-height(r)
  if bf > 1.int32 then
    match l
      Node(_, lk, lseq, lrole, ltok, lhsh, ll, lr) ->
        if avl-height(ll) >= avl-height(lr) then
          make-node(lk, lseq, lrole, ltok, lhsh, ll, make-node(k, seq, role, tok, hsh, lr, r))
        else
          match lr
            Node(_, lrk, lrseq, lrrole, lrtok, lrhsh, lrl, lrr) ->
              val nl = make-node(lk, lseq, lrole, ltok, lhsh, ll, lrl)
              val nr = make-node(k, seq, role, tok, hsh, lrr, r)
              make-node(lrk, lrseq, lrrole, lrtok, lrhsh, nl, nr)
            Empty -> make-node(k, seq, role, tok, hsh, make-node(lk, lseq, lrole, ltok, lhsh, ll, Empty), r)
      Empty -> make-node(k, seq, role, tok, hsh, Empty, r)
  elif bf < -1.int32 then
    match r
      Node(_, rk, rseq, rrole, rtok, rhsh, rl, rr) ->
        if avl-height(rr) >= avl-height(rl) then
          make-node(rk, rseq, rrole, rtok, rhsh, make-node(k, seq, role, tok, hsh, l, rl), rr)
        else
          match rl
            Node(_, rlk, rlseq, rlrole, rltok, rlhsh, rll, rlr) ->
              val nl = make-node(k, seq, role, tok, hsh, l, rll)
              val nr = make-node(rk, rseq, rrole, rtok, rhsh, rlr, rr)
              make-node(rlk, rlseq, rlrole, rltok, rlhsh, nl, nr)
            Empty -> make-node(k, seq, role, tok, hsh, l, make-node(rk, rseq, rrole, rtok, rhsh, Empty, rr))
      Empty -> make-node(k, seq, role, tok, hsh, l, Empty)
  else
    make-node(k, seq, role, tok, hsh, l, r)

fun avl-insert( t : avl, k : int64, seq : int64, role : int32, tok : int64, hsh : int64 ) : avl
  match t
    Empty -> Node(1.int32, k, seq, role, tok, hsh, Empty, Empty)
    Node(h, tk, tseq, trole, ttok, thsh, l, r) ->
      if k < tk then
        avl-balance-node(tk, tseq, trole, ttok, thsh, avl-insert(l, k, seq, role, tok, hsh), r)
      elif k > tk then
        avl-balance-node(tk, tseq, trole, ttok, thsh, l, avl-insert(r, k, seq, role, tok, hsh))
      else
        Node(h, k, seq, role, tok, hsh, l, r)

struct pop-min-res
  pm-key  : int64
  pm-seq  : int64
  pm-role : int32
  pm-tok  : int64
  pm-hash : int64
  pm-tree : avl

fun avl-pop-min( t : avl ) : pop-min-res
  match t
    Node(_, tk, tseq, trole, ttok, thsh, Empty, r) ->
      Pop-min-res(tk, tseq, trole, ttok, thsh, r)
    Node(_, tk, tseq, trole, ttok, thsh, l, r) ->
      val sub = avl-pop-min(l)
      val nt = avl-balance-node(tk, tseq, trole, ttok, thsh, sub.pm-tree, r)
      Pop-min-res(sub.pm-key, sub.pm-seq, sub.pm-role, sub.pm-tok, sub.pm-hash, nt)
    Empty ->
      Pop-min-res(0.int64, 0.int64, 0.int32, 0.int64, 0.int64, Empty)

fun avl-delete( t : avl, k : int64 ) : avl
  match t
    Empty -> Empty
    Node(_, tk, tseq, trole, ttok, thsh, l, r) ->
      if k < tk then
        avl-balance-node(tk, tseq, trole, ttok, thsh, avl-delete(l, k), r)
      elif k > tk then
        avl-balance-node(tk, tseq, trole, ttok, thsh, l, avl-delete(r, k))
      else
        match l
          Empty -> r
          _ ->
            match r
              Empty -> l
              _ ->
                val pm = avl-pop-min(r)
                avl-balance-node(pm.pm-key, pm.pm-seq, pm.pm-role, pm.pm-tok, pm.pm-hash, l, pm.pm-tree)

fun avl-lookup( ^t : avl, k : int64 ) : int64
  match t
    Empty -> 0.int64
    Node(_, tk, tseq, _, ttok, thsh, l, r) ->
      if k < tk then avl-lookup(l, k)
      elif k > tk then avl-lookup(r, k)
      else xor(xor(thsh, ttok * 31.int64), tseq)

fun avl-fold-inorder( ^t : avl, h0 : int64, c0 : int64 ) : (int64, int64)
  match t
    Empty -> (h0, c0)
    Node(_, tk, tseq, trole, ttok, thsh, l, r) ->
      val (h1, c1) = avl-fold-inorder(l, h0, c0)
      val h2 = fnv-u64(h1, tk)
      val h3 = fnv-u64(h2, tseq)
      val h4 = fnv-u64(h3, trole.int64)
      val h5 = fnv-u64(h4, ttok)
      val h6 = fnv-u64(h5, thsh)
      avl-fold-inorder(r, h6, c1 + 1.int64)

fun bench-w4() : <ndet,console,div,exn> ()
  val steps = 10000
  var rng := -3335678366873096957.int64 // 0xd1b54a32d192ed03
  var root : avl := Empty
  var snapshots : vector<avl> := vector(160, Empty)
  var snap-len := 0
  var query-acc := fnv-offset
  var verify-acc := fnv-offset

  val t0 = now-ns()
  var step := 0
  while { step < steps }
    rng := lcg-step(rng)
    val op = lcg-u32(rng).int % 100
    val step64 = step.int64
    if op < 70 then
      rng := lcg-step(rng)
      val k = (lcg-u32(rng).int % 4096).int64
      rng := lcg-step(rng)
      val tok = (10 + (lcg-u32(rng).int % 500)).int64
      val role = (step % 3).int32
      val h = fnv-u64(fnv-u64(fnv-offset, step64), k * 131.int64 + tok)
      root := avl-insert(root, k, step64, role, tok, h)
    elif op < 85 then
      rng := lcg-step(rng)
      val k = (lcg-u32(rng).int % 4096).int64
      root := avl-delete(root, k)
    else
      rng := lcg-step(rng)
      val k1 = (lcg-u32(rng).int % 4096).int64
      val q = avl-lookup(root, k1)
      query-acc := fnv-u64(query-acc, q)
      val k2 = (k1 + 17.int64) % 4096.int64
      rng := lcg-step(rng)
      val tok = (10 + (lcg-u32(rng).int % 500)).int64
      root := avl-insert(root, k2, step64, (step % 3).int32, tok, query-acc)

    if (step % 64) == 0 then
      snapshots[snap-len] := root
      snap-len := snap-len + 1

    if (step % 500) == 0 && snap-len > 0 then
      val idx = (step / 500) % snap-len
      match snapshots[idx]
        Node(sh, sk, _, _, _, shsh, _, _) ->
          verify-acc := fnv-u64(verify-acc, sk)
          verify-acc := fnv-u64(verify-acc, sh.int64)
          verify-acc := fnv-u64(verify-acc, shsh)
        Empty ->
          verify-acc := fnv-u64(verify-acc, 0.int64)

    step := step + 1

  val (final-hash, final-count) = avl-fold-inorder(root, fnv-offset, 0.int64)
  var history-hash := fnv-offset
  var history-nodes := 0.int64
  if snap-len > 0 then
    val (h1, c1) = avl-fold-inorder(snapshots[0], history-hash, history-nodes)
    val (h2, c2) = avl-fold-inorder(snapshots[snap-len / 2], h1, c1)
    val (h3, c3) = avl-fold-inorder(snapshots[snap-len - 1], h2, c2)
    history-hash := h3
    history-nodes := c3

  // Explicitly drop root and snapshots inside timed window to match Zig/C++ teardown
  root := Empty
  snapshots := vector(0, Empty)
  val t1 = now-ns()

  val total-ms = (t1 - t0).int.float64 / 1000000.0
  val ops-s = steps.float64 / (total-ms / 1000.0)
  println(
    "W4 lang=koka steps=" ++ steps.show ++
    " total_ms=" ++ fmt-f64(total-ms, 3.int32) ++
    " ops_s=" ++ fmt-f64(ops-s, 1.int32) ++
    " final_nodes=" ++ final-count.show ++
    " snaps=" ++ snap-len.show ++
    " history_nodes=" ++ history-nodes.show ++
    " root_checksum=" ++ hex64(final-hash) ++
    " history_checksum=" ++ hex64(history-hash) ++
    " verify_acc=" ++ hex64(verify-acc) ++
    " query_acc=" ++ hex64(query-acc) ++
    " vmhwm_kib=" ++ vm-hwm-kib().show ++
    " rumaxrss_kib=" ++ ru-maxrss-kib().show
  )

// ============================================================================
// CLI Entrypoint
// ============================================================================

fun parse-int-simple( s : string, fallback : int ) : int
  match parse-int(s)
    Just(v) -> v
    Nothing -> fallback

pub fun main() : <ndet,console,div,exn> ()
  val args = get-args()
  var mode := "all"
  var sse-path := "/tmp/uz801-bench/sse_10k.txt"
  var iters := 10
  var show-version := False

  fun loop( xs : list<string> )
    match xs
      Nil -> ()
      Cons("--version", _) -> show-version := True
      Cons("--bench", Cons(m, rest)) -> { mode := m; loop(rest) }
      Cons("--sse", Cons(p, rest)) -> { sse-path := p; loop(rest) }
      Cons("--iters", Cons(n, rest)) -> { iters := parse-int-simple(n, 10); loop(rest) }
      Cons(_, rest) -> loop(rest)

  loop(args)

  if show-version then
    println("koka-uz801-bench 1.0.0")
  elif mode == "w2" then
    bench-w2(sse-path, iters, False)
  elif mode == "w2-sslice" then
    bench-w2(sse-path, iters, True)
  elif mode == "w3" then
    bench-w3()
  elif mode == "w4" then
    bench-w4()
  elif mode == "all" then
    bench-w2(sse-path, iters, False)
    bench-w3()
    bench-w4()
  else
    println("unknown mode: " ++ mode)
