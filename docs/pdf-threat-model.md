# SecurePDF Local Scanner Threat Model

SecurePDF is a local static pre-opening scan. It combines typed PDF structure,
behavioral rules, bounded payload decoding, local malware signatures, and link
safety. It does not upload PDFs to an external scanner.

The product reports four states:

- **Green, Clean PDF:** no supported compromise or review signal was found and
  all required engines completed.
- **Yellow, Review PDF/Links:** real active content or a corroborated link risk
  exists, but malware was not proven.
- **Orange, Could Not Verify:** the file could not be inspected completely.
  Encryption, truncation, parser rejection, and engine outages belong here.
- **Red, Unsafe:** a current malware signature or a high-confidence compromise
  capability was found.

Format oddities never become yellow or red by themselves.

## Research Basis

- [ISO 32000-1](https://www.iso.org/standard/51502.html) defines PDF objects,
  streams, actions, forms, embedded files, encryption, and cross-reference
  structures.
- [qpdf JSON v2](https://qpdf.readthedocs.io/en/latest/json.html) exposes a
  complete typed object representation, including objects stored inside object
  streams. SecurePDF uses this representation instead of document-wide keyword
  matching.
- [ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html) supplies current
  local malware signatures. The bot sends bytes to a private `clamd` sidecar
  through `INSTREAM`; no PDF path or PDF bytes leave the host.
- Research on [PDF scanner evasion](https://arxiv.org/abs/1901.05674) shows why
  keyword-only and single-parser scanners are easy to evade.
- [SAFE-PDF](https://arxiv.org/abs/1810.12490) supports behavior-oriented
  analysis and conservative handling of JavaScript rather than treating every
  script token as malware.
- [PDFiD](https://blog.didierstevens.com/programs/pdf-tools/) informs the
  independent canonical-name pass. SecurePDF does not use PDFiD keyword counts
  as verdict evidence because names found inside image or metadata streams can
  be false positives.

## Structural Analysis

qpdf JSON is the primary semantic view. SecurePDF:

- resolves indirect references and objects hidden in object streams;
- starts from the catalog, page events, document JavaScript name trees, and
  action chains;
- parses XFA packet XML without external entities and extracts event scripts,
  form submissions, and external targets;
- inspects RichMedia annotation activation scripts and follows RichMedia assets
  through their FileSpec references;
- distinguishes automatic actions from user-triggered actions;
- scopes JavaScript analysis to the actual `/JS` value or stream;
- scopes attachment analysis to `/EmbeddedFile` streams and FileSpec `/EF`
  references;
- keeps unrelated page, image, font, metadata, and private streams out of the
  JavaScript and attachment verdicts.

A second, parser-independent lexer canonicalizes PDF name escapes and compares
real `/S` action-name pairs with qpdf's typed action view. It skips comments,
literal strings, hexadecimal strings, and stream bytes. A disagreement is
orange because the active behavior could not be established consistently; a
raw keyword count never creates yellow or red.

If qpdf rejects a file, times out, or is unavailable, SecurePDF runs a limited
fallback scan and reports orange in production. It does not call parser failure
malware. qpdf repair warnings alone are accepted and stay green when the typed
object graph is complete.

## Red Threshold

Red is reserved for high-confidence evidence:

- a non-heuristic ClamAV malware signature;
- a PDF `/Launch` action;
- `javascript:`, `file:`, or `data:` action targets;
- local, UNC/network, executable, or script file action targets;
- an actual embedded PE, ELF, Mach-O, Windows shortcut, shell/PHP/HTA script,
  or Flash payload;
- correlated exploit JavaScript, such as a vulnerable API plus obfuscation and
  heap-spray/shellcode indicators;
- a PDF/executable polyglot with executable magic before the PDF header;
- a direct request to submit a seed phrase, recovery phrase, mnemonic, or
  private key.

Single words such as `heap`, `shellcode`, `PowerShell`, `eval`, `unescape`, or
`util.printf` are not red by themselves. They must occur in the relevant action
payload and meet correlation rules, unless a malware signature independently
detects the file.

## Yellow Threshold

Yellow means review, not proven malware:

- automatic JavaScript, including benign-looking document-open scripts;
- automatic form submission or remote-document opening;
- JavaScript that uses privileged file or network APIs;
- XFA scripts that open URLs, submit data, use external connections, or access
  embedded files; harmless XFA calculations stay green;
- embedded ZIP, RAR, 7z, gzip, Office/OLE, or HTML content;
- attachments declared as executable, script, or macro-enabled file types;
- PUA or any ClamAV heuristic signature;
- shortened links, link hubs, raw IP links, misleading `@` links,
  Unicode/punycode hosts, risky downloads, or brand-like lookalike domains;
- an explicit wallet-connect or transaction-signing request only when it
  corroborates an independently deceptive link signal.

Ordinary user-triggered form JavaScript, normal HTTPS actions, safe QR links,
legitimate crypto wording, airdrop/claim copy, rewards, and urgency language on
an ordinary domain stay green. Those words never create a verdict by
themselves.

## Orange Threshold

Orange protects accuracy when coverage is incomplete:

- missing or unrecognizable PDF structure that qpdf cannot recover;
- unsupported/password encryption that prevents semantic inspection;
- missing qpdf or local signature service in production;
- parser timeout or rejection;
- ClamAV encrypted/limit-exceeded heuristics.

Header placement, EOF/xref issues, unusual versions, incremental updates, and
similar deviations are ignored when qpdf still produces a complete object graph.

## Payload Handling

Raw stream data is obtained through qpdf JSON and decoded with strict output
limits. SecurePDF supports Flate, LZW (including `EarlyChange`), ASCIIHex,
ASCII85, RunLength, TIFF/PNG predictors, and ordered multi-filter chains, then
checks bounded hex, Base64, percent-encoded, and nul-padded variants. It does not
uncompress every stream into an unbounded normalized PDF. An active or embedded
stream that cannot be decoded completely produces orange.

Archive and Office headers are yellow because attachments are not malware by
definition. Executable and script headers are red because they introduce a
direct executable payload. A magic value inside an unrelated image or page
stream is ignored.

## Link Safety

Links come from typed PDF actions, visible text via `pdftotext`, and QR codes on
the first five rendered pages. Metadata namespaces and private application data
are excluded. A QR code is only another link source; it is not suspicious by
itself.

Seed/private-key safety advice such as "never share your seed phrase" is not a
secret request. Static wallet wording is deliberately narrow: only explicit
connect/sign requests can corroborate a shortener, link hub, raw IP, misleading
`@`, Unicode lookalike, or brand-like domain that was already yellow. Domains
are normalized and deduplicated before display.

## Known Limits

- Static analysis cannot prove that every future PDF-reader vulnerability is
  impossible.
- Signatures can detect known malware but cannot guarantee detection of a novel
  exploit.
- A clean result does not prove that every ordinary HTTPS destination is honest.
- SecurePDF intentionally prioritizes low false-positive rates. Ambiguous
  coverage is orange rather than mislabeled as malware.
