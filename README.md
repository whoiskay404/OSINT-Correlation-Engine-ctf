# OSINT Correlation Engine

A CTF research assistant that takes scattered public clues and turns them into one
correlated picture. It runs on **Kali Linux**, prefers the box's native recon
binaries (`dig`, `whois`, `openssl`, `curl`, `exiftool`, `pdfinfo`, `strings`,
`ripgrep`), and falls back to pure Python when a binary is missing.

Everything lives in **one SQLite database per case**, so a case can be copied,
diffed, reopened and written up later.

Two kinds of edge end up in the graph, and it helps to know which is which:

```
evidence edges                     intelligence edges

dana@acme.test                     portal.acme.test
     │ observed_in                      │ resolves_to
     ▼                                  ▼
  hint.txt                         10.13.37.4
     ▲                                  ▲
     │ observed_in                      │ cert_covers
   dana@acme.test                 *.portal.acme.test
```

Evidence edges come from reading files. Intelligence edges come from lookups.
`graph path` walks both, which is how two unrelated-looking clues end up joined.

## Why it exists

A CTF challenge rarely hands you a domain and asks you one question. It hands you
a filename, a certificate, a DNS record and a username, and expects you to notice
they are the same person. This tool keeps the provenance for every pivot, links
them automatically, and lets you search the raw evidence alongside the graph.

## Install

On Kali:

```bash
sudo ./scripts/install-kali.sh
source ~/.venvs/osint/bin/activate
osint tools
```

The script installs the native recon tools, creates a virtualenv, and installs
the engine with its Python fallbacks. It uses `sudo` only for `apt`, so the
virtualenv is created in your own home even when you invoke it with `sudo`.
Options:

| Flag | Effect |
| --- | --- |
| `--no-fallbacks` | engine only, no Python fallback libraries |
| `--minimal` | engine and fallbacks, no apt packages (no root needed) |

From source, without the script:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[fallbacks,dev]"
```

Python 3.10 or newer. The engine works without any optional library; it just
falls back to more manual work. `osint tools` always tells you what is present.

## Core concepts

Four nouns cover the whole tool. Learning these makes every command obvious.

| Noun | Meaning |
| --- | --- |
| **case** | one challenge, one directory, one `case.db` |
| **entity** | a pivot, tagged by kind: `email`, `ip`, `url`, `domain`, `subdomain`, `certificate`, `nameserver`, `mx`, `person`, `organization`, `flag`, `handle`, `hash`, `uuid`, `mac`, `onion`, `filename`, `note` |
| **relation** | a typed, directed edge between two entities |
| **observation** | one sighting of an entity: which file, which tool, the raw output, when |

An entity is never created without evidence. Every pivot carries the observation
that produced it, so a report can always answer *"why do you think that?"*.

The relations the engine emits are:

| Relation | Means |
| --- | --- |
| `observed_in` | this pivot was found in that file |
| `mentions` | this clue referred to that entity |
| `same_as` | two pivots are the same thing under different names |
| `subdomain_of` | `a.example.com` belongs to `example.com` |
| `resolves_to` | this domain resolves to that IP |
| `nameserver_of` | this host is a nameserver for that domain |
| `registered_email` / `registered_by` | WHOIS contact for that domain |
| `related_to` | a general association from a lookup record |
| `mail_for` | this MX record serves that domain |
| `cert_issued_by` / `cert_covers` | certificate ↔ issuer, and certificate ↔ SAN |
| `hosted_on` | this host serves that IP or domain |
| `links_to` | a redirect or hyperlink between URLs |

You can add your own with `entity relate`, and they behave identically to the
automatic ones.

## Quick start

A realistic pass over a challenge directory, with real output.

```bash
# 1. Create the case. Everything lands under the workspace you choose.
osint -w ~/ctf case new my-challenge -d "Vendor portal, leaked banner"

# 2. Bulk-ingest the challenge files: text, images, PDFs, Office docs, archives.
osint -w ~/ctf scan ~/downloads/challenge --case my-challenge

# 3. Pull real intelligence on anything you found.
osint -w ~/ctf lookup domain portal.acme.test --case my-challenge

# 4. Ask what you already know before spending more lookups.
osint -w ~/ctf entity list --case my-challenge --kind email

# 5. Read the graph, the chronology, and the write-up.
osint -w ~/ctf graph show --case my-challenge
osint -w ~/ctf timeline --case my-challenge --gaps
osint -w ~/ctf report --case my-challenge
```

`case new` prints the layout it created:

```
Case 'my-challenge' ready at /home/you/ctf/cases/my-challenge
  evidence: /home/you/ctf/cases/my-challenge/evidence
  exports:  /home/you/ctf/cases/my-challenge/exports
```

`scan` reports what it understood, not just what it read:

```
Scanned 2 files in /home/you/downloads/challenge
  text=2 images=0 documents=0 archives=0
  entities=9 observations=7

Evidence copied to /home/you/ctf/cases/my-challenge/evidence
Next: osint graph --case my-challenge
```

A case directory looks like this:

```
~/ctf/cases/my-challenge/
├── case.db        # entities, relations, observations, events, notes
├── evidence/      # copied challenge files
├── exports/       # graphs, timelines
└── report.md
```

## Which command when?

This is the short version. Reach for the lookup commands to gather, the graph and
search commands to reason, and the `extract`/`clues` commands to triage.

| If you want to… | Use | Why not the alternative |
| --- | --- | --- |
| Ingest a whole challenge directory | `scan <dir>` | The normal starting point. Copies evidence, extracts everything, links it |
| Handle one file, without copying evidence | `clues scan <file>` | Lighter than `scan`; `--record` controls whether it persists |
| Triage an unknown artifact you don't want to ingest | `extract file\|image\|strings` | Metadata only — but note these **do** record, see below |
| Get everything about a hostname | `lookup domain <host>` | One pass: WHOIS + DNS + TLS + HTTP, all linked |
| Ask one specific question about a host | `lookup dns\|whois\|cert\|http` | Faster and quieter than the full sweep |
| Explore without polluting the case | add `--no-record` | Prints results, stores nothing |
| See what you already know | `entity list` / `entity show` | **Do this before more lookups** — avoids duplicate work |
| Record an inference the tools missed | `entity relate a kind b` | This is the analyst's edge; the tool cannot guess your reasoning |
| Attach context to a pivot | `entity note <value> "<text>"` | Keeps the reasoning next to the pivot it explains |
| Write down an observation | `note add "<text>"` | Freeform — and any clues in the text are harvested too |
| Answer "are these two things connected?" | `graph path <a> <b>` | The core correlation question |
| Find the load-bearing pivots | `graph show` | Hubs and clusters; `--min-degree 2` cuts noise |
| Map one pivot's blast radius | `graph neighbors <value>` | `--depth 2` for two hops |
| Understand what happened, and when | `timeline` | `--gaps` exposes quiet periods worth revisiting |
| Find a string you only half-remember | `search <query>` | Searches the database **and** the raw evidence |
| Produce the write-up | `report` | Markdown, with evidence citations and open threads |
| Put the graph in a report or slide | `graph export` | `dot`, `mermaid`, `graphml`, `json` |
| Check your tooling before starting | `tools` | Says which native binaries were found |

### A few habits that pay off

- **Check `entity show` before you look up.** Re-running `lookup domain` on a
  host you have already recorded buys you nothing.
- **Use `--no-record` while exploring.** Once you know a host matters, run it
  again without the flag so the graph keeps the useful pivots.
- **Use `note add` as you work.** It harvests clues from what you type, so your
  reasoning becomes both prose *and* graph edges.
- **Run `graph show --min-degree 2`** on a big case. Long lists of one-off pivots
  hide the two or three nodes that actually matter.

## Command reference

Global options, valid on every command:

| Option | Default | Meaning |
| --- | --- | --- |
| `-w`, `--workspace` | `$OSINT_WORKSPACE` or `~/.osint` | where cases live |
| `--timeout` | `15` | per-tool timeout in seconds |
| `-v`, `--verbose` | off | more detail, including tool invocation |
| `--version` | | print version and exit |

Nearly every command takes `--case NAME` (default `default`) to choose the case.

### Case management

| Command | What it does |
| --- | --- |
| `case new <name>` | Create a case. `-d/--description` |
| `case list` | Every case in the workspace |
| `case info <name>` | Summary and directory layout |
| `case delete <name>` | Delete a case. `--yes` skips the prompt |

### Ingesting evidence

| Command | What it does |
| --- | --- |
| `scan <dir>` | Bulk-ingest a directory. `--copy/--no-copy` (copies by default), `--extract-archives` to unpack and descend, `--json` |
| `clues scan <file>` | Harvest pivots from one file or directory. `--record/--no-record`, `--json` |
| `clues urls` | Group known URLs by host. `--path <dir>` greps a directory too |
| `clues handles` | Organise usernames, rank by similarity. `--similar`, `--profiles/--no-profiles`, `--path` |

`scan` and `clues scan` are the only commands that *copy* evidence into the case,
which is what makes the case self-contained and portable.

### Extracting metadata

| Command | What it does |
| --- | --- |
| `extract file <paths>...` | Document properties for PDF, DOCX, XLSX, PPTX, ODF, text. `--text` prints body text (it is always parsed), `--json` |
| `extract image <paths>...` | EXIF, GPS, camera and software tags. `--json` |
| `extract strings <paths>...` | Printable strings from binaries. `--min-length` (6), `--limit` (100), `--grep <regex>` |

> **Note:** the `extract` commands record into the case and have **no**
> `--no-record` opt-out, unlike `lookup dns` and `clues scan`. Use `--json` plus a
> throwaway workspace if you want a read-only peek.

### Looking things up

All of these hit the network and prefer native tools.

| Command | What it does |
| --- | --- |
| `lookup domain <host>` | The full sweep: WHOIS + DNS + TLS + HTTP. `--no-whois`, `--no-dns`, `--no-cert`, `--http/--no-http`, `--tags`, `--json` |
| `lookup dns <domain>` | One record type. `--type` (`A`, `AAAA`, `MX`, `NS`, `TXT`, …), `--no-record`, `--json` |
| `lookup whois <domain>` | Registrar and dates. `--raw` for the full dump, `--json` |
| `lookup cert <host>` | TLS certificate, SANs, fingerprint. `-p/--port` (443), `--raw`, `--json` |
| `lookup http <url>` | Status, headers, redirects, page metadata. `--body` to fetch and parse, `--json` |

`lookup domain` is the workhorse. Reach for the single-source commands when you
know exactly what you need, or when the full sweep is too slow.

### Working the graph

| Command | What it does |
| --- | --- |
| `graph show` | Pivots by degree, clusters, strongest paths. `--min-degree`, `--kinds`, `--limit` |
| `graph path <src> <dst>` | Shortest relationship chain. `--depth` (3) |
| `graph neighbors <value>` | What one pivot connects to. `--depth` (1) |
| `graph export` | Write to a file. `--format`, `-o`, `--min-degree` |

```console
$ osint graph path dana@acme.test 10.13.37.4 --case demo
dana@acme.test --[observed_in]--> brief.txt --[observed_in]--> 10.13.37.4
```

That chain is the point of the tool: two things that looked unrelated, joined by
the file that mentioned both.

### Recording your own reasoning

| Command | What it does |
| --- | --- |
| `entity list` | Recorded entities. `--kind`, `--limit` (50), `--json` |
| `entity show <value>` | Everything known about one entity, with evidence |
| `entity relate <src> <rel> <dst>` | Create an edge, creating either entity if new. `--confidence` (1.0), `--kind "src:dst"` |
| `entity note <value> <text>` | Attach a note, creating the entity if new. `--kind` |
| `note add <text>` | Freeform case note; clues in the text are harvested. `--tags` |
| `note list` | Notes, newest first. `--limit` (30) |

`entity relate` is where you beat the automation: if the tool linked nothing but
you know a subdomain and its apex share an operator, say so, and it becomes an
edge that `graph path` can traverse.

### Analysis and output

| Command | What it does |
| --- | --- |
| `timeline` | Every dated event, chronologically. `--kind`, `--since`, `--until`, `--limit` (0 = all), `--gaps`, `--format text\|csv\|mermaid\|json` |
| `search <query>` | Query the database and the evidence files. `--files/--no-files`, `--kind`, `--limit` (25), `--full` |
| `report` | Markdown write-up. `-o/--output`, `--title` |
| `tools` | Which native binaries were detected |

```console
$ osint timeline --case demo --gaps
2023-10-02   backup at 198.51.100.9 created 2023-10-02
             file:dump.txt

2023-11-05   ...https://portal.acme.test/admin Server 10.13.37.4 -- banner 2023-11-05
             file:brief.txt

Notable gaps (possible unobserved activity):
  2023-10-02 -> 2023-11-05  (34 days)

2 events over 34.0 days: mention=2
```

### Scripting

`--json` is available on the commands that **produce** data:

```
scan              clues scan         entity list
extract file      extract image
lookup domain     lookup dns         lookup whois
lookup cert       lookup http
```

The commands that **render for a human** — `graph *`, `report`, `search`,
`timeline`, `note *`, `clues urls`, `clues handles`, `extract strings` — do not
take `--json`. Use `timeline --format json` for machine-readable timeline data,
and `graph export --format json` for the graph.

`graph export` accepts `dot`/`gv`, `mermaid`/`mmd`, `graphml`, `json`, and
`text`/`txt`. If you omit `--format`, it infers one from the output file
extension, so `-o graph.mmd` just works. `timeline --format` accepts `text`
(default), `csv`, `mermaid`, and `json`.

## What it extracts

**Lookups** — A/AAAA/CNAME/MX/NS/TXT records, registrar and creation dates,
certificate SANs and fingerprints, redirect chains, page titles and authors.

**Files** — EXIF (including GPS), OOXML and ODF document properties, PDF Info and
XMP metadata, plaintext, gzip/bz2/xz layers, zip archives, and `strings` output
from binaries.

**Clues** — domains, subdomains, URLs, IPs, emails, usernames, file hashes,
flags, filenames, UUIDs, MAC addresses, onion addresses and dates.

## Design notes

- **Provenance is never lost.** Every entity carries the observations that
  produced it: source, tool, raw output and parsed detail. Reports cite them.
- **Relations are first-class.** DNS records, certificate SANs, redirects,
  document authors and co-occurring clues all become edges, which is what makes
  `graph path` useful.
- **Native first, Python second.** `ToolRegistry` shells out when the binary is
  present and falls back when it is not. Timestamps are normalised to UTC and
  flagged when the source had no offset, so the timeline stays honest.
- **Offline-friendly.** Search, timeline, graph and report all work against the
  case database with no network access. Only the `lookup` commands need a network.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `OSINT_WORKSPACE` | `~/.osint` | where cases are stored |
| `OSINT_HTTP_TIMEOUT` | `15` | per-tool timeout in seconds |
| `OSINT_RESOLVERS` | `1.1.1.1,8.8.8.8` | resolvers passed to `dig` |
| `OSINT_USER_AGENT` | engine UA | HTTP User-Agent |
| `NO_COLOR` | unset | disable coloured output |

The workspace can also be set per-invocation with `osint -w <dir>`, and
`--timeout` overrides the per-tool timeout for a single run.

## Development

```bash
pip install -e ".[dev]"
python -m pytest tests -q
ruff check osint tests
```

Native tool calls are exercised through a fake registry, so the suite runs
anywhere without Kali or network access.

## Scope

This tool reads **public** registration, DNS, certificate and HTTP metadata. It
does not attempt authentication, brute force, exploitation, or anything that
reaches systems you have not been given. Use it on challenges and systems you
are authorised to investigate.

## License

MIT.