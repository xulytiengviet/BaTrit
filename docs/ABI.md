# BAT-ABI/1.0 — normative reference profile

## Digit and text
ASCII '-' = -1, '0' = 0, '+' = +1; order MSB first. d=9*(t0+1)+3*(t1+1)+(t2+1), d in 0..26. Balanced value = d-13. Raw no whitespace, grouped ASCII space between trytes; parser accepts ASCII SP/TAB/CR/LF only; rejects U+2212. Profile is explicitly selected out-of-band, not auto-detected. Empty stream is valid data, not a program.
- base27 and cvss: alphabet "abcdefghijklmnopqrstuvwxyz " (B27 RC3). CVSS is literal encoded text; no implicit conversion.
- numeric27: alphabet "0123456789ABCDEFGHIJKLMNOPQ" (CIR).
- ascii: 7-bit ASCII, six trits per character.
- utf8 and binary byte transport: six trits per byte, d_hi=floor(byte/27), d_lo=byte%27. Reject pair values >255. Strict UTF-8, preserve BOM and normalization. Byte transport is not B27 compression.
- signed word: six trits, range -364..364, balanced numeric value; encode offset n+364 in two base27 digits.
- CRT108 is separate metadata; existing TinyKk formula (81*a+28*b)%108 preserved conceptually, not serialized by this ABI.

## Bytecode VM profile BAT-VM/1
3-trit opcodes encode digit IDs, PUSH has six-trit signed immediate. Stack LIFO; arithmetic consumes operands a then b (b is top), result checked in signed range, no wrap. EMIT pops and outputs six raw trits. HALT mandatory, must be last. No jumps, native syscalls, external IO or shell execution.
| ID | Tryte | Operation |
|---:|---|---|
|0|---|HALT|
|1|--0|PUSH|
|2|--+|ADD|
|3|-0-|SUB|
|4|-00|MUL|
|5|-0+|NEG|
|6|-+-|EMIT|
|7|-+0|DUP|
|8|-++|DROP|

IDs 9..26 reserved and rejected. Validate full program before running. Max 100000 instructions, 4096 stack slots, 65536 emitted words. Input data <=1 MiB decoded; parser raw input <=8 MiB characters. No partial VM stdout on failure; CLI errors go to stderr and exit nonzero. File transport reads bytes, decode-file writes bytes, not executable launch. Raw transport has no embedded header, checksum or authentication: callers must bind version/profile/length and any integrity/authentication envelope externally. Do not execute arbitrary host machine bytes.

## CVNSS oracle
5.0.0-audit-safe SHA-256 8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708. Verify SHA and selfTest before using embedded or legacy trusted user-supplied JS. No fallback. Studio 1.3 embeds the exact original under src/cvnss-converter.js; existing rights and notices are unchanged. Compact cvss is lossless only relative to its symbols; CQN many-to-one mappings are not generally reversible. vi-pack encodes UTF-8 JSON {abi,oracle,source,cvss}; vi-unpack recomputes projection and returns exact source. This is consistency checking, not authenticity.

## Golden vector
toiy iwy vidf = +-0 00+ -++ ++- +++ -++ +00 ++- +++ +0- -++ -0- -0+
Canonical CQN: tôi yêu việt (requires pinned oracle). 
