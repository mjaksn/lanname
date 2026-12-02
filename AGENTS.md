# AGENTS.md

Guidance for coding agents working in this repository.

## What this is

`lanname` turns an IP address into a hostname on a local network. It has
three ways of asking, tried in a fixed order: reverse DNS, then mDNS to
224.0.0.251, then a NetBIOS status query sent straight to the host. Lookups
run on background worker threads behind a TTL cache, so `Resolver.lookup()`
only ever reads the cache and returns at once.

Read `README.md` before changing behaviour. It is the definition of the
public API, and `CHANGELOG.md` says so explicitly: the public API is
everything in `lanname.__all__` plus the module-qualified constants listed
under "Ceilings".

## Data sensitivity: Level 2

This project handles records tied to a person or a device owner. Even where
they do not look sensitive, they may become sensitive when combined with
other data, so treat all of it as sensitive.

- Screenshots, sample output, logs, captures and fixtures taken from the
  author's own running of the software are personal data. Scrutinise every
  one before it is published anywhere: the repository, an issue, a pull
  request, a release, documentation, or a paste into another service.
- Prefer synthetic data in examples, tests and documentation. Use the address
  ranges and names reserved for documentation, not real ones.
- Screenshots added to the repository, debugging data the application
  collects, production user data and production infrastructure all need
  extra care on this project.
- Real data is shared only after a case by case check of exactly what will
  be shared, or through an established anonymisation process for that data
  source. Do not decide this alone: ask the author.
- Before adding code, assets or data that somebody else wrote, check that its
  licence allows the use and is compatible with this project's own licence.
  Keep the notices the licence requires, record the source and version, and
  add nothing whose licence or origin is unknown.

## Layout

| path | |
| --- | --- |
| `lanname/__init__.py` | re-exports, `__version__`, the package NullHandler |
| `lanname/resolver.py` | the `Resolver`, plus `mdns_reverse` and `netbios_name` and the wire format helpers they use |
| `lanname/addrs.py` | `addr_kind()`, which decides whether an address is worth asking about |
| `tests/test_resolver.py` | the whole suite, 76 tests |
| `tools/poker/` | the reply crafting tool, a separate program with its own README and AGENTS.md |
| `tools/harness/` | the resolver harness, the same again: a window for driving a live resolver |
| `.idea/runConfigurations/` | the commands below as PyCharm run configurations, for this package and for both tools; the rest of `.idea` is ignored |
| `.vscode/` | the same commands for VS Code, `launch.json` for the runs and `tasks.json` for ruff and mypy |

## Commands

Run from the repository root. Nothing needs installing to run the suite:
the package has no dependencies and the tests reach no network.

```
python -m unittest discover          # 76 tests, about half a second
python -m unittest discover -v       # what CI runs
python -m ruff check .               # lint, configured in pyproject.toml
python -m mypy lanname               # types, configured in pyproject.toml
```

A single test, a single class, or a single module:

```
python -m unittest tests.test_resolver.CacheBehaviour.test_names_are_actually_cached
python -m unittest tests.test_resolver.Modes
python -m unittest tests.test_resolver
```

`ruff` and `mypy` are not declared anywhere as dev dependencies, since there
is no dev extra; CI installs them with `pip install ruff mypy`.

Packaging is checked by CI (`python -m build`, then `twine check dist/*`,
then a wheel installed into a throwaway venv and imported from another
directory). To reproduce that job locally, install the two tools it needs
first, since neither is present by default:

```
pip install build twine
python -m build
twine check dist/*
```

## Constraints that must not be broken

**No dependencies.** Standard library only, and this is a decision rather
than an accident: the comment above the empty `dependencies` list in
`pyproject.toml` says a package whose whole job is turning an address into a
name should not be the reason anything else has to be audited or upgraded.
Do not add a runtime dependency, and do not add a test dependency either;
the suite is `unittest` for the same reason.

**Python 3.9 is the floor.** No `X | None` unions, no builtin generics such
as `dict[str, str]`; use `typing.Dict` and `typing.Optional`, as
`addrs.py` already does. The ruff rule selection (`E`, `F`, `W`, `I`, `B`)
deliberately leaves out the pyupgrade rules for exactly this reason, so lint
passing is not evidence that the syntax is old enough.

**Line lengths.** 88 columns for Python, enforced by ruff. 80 columns for
markdown prose, matching `README.md` and `CHANGELOG.md`; tables and code
blocks run as long as they need to.

**Modes stay as they are unless the change is deliberate and documented.**
`"dns"` has been the default since 0.2.0, `"off"` is static entries only and
starts no threads, and `"all"` is the mode that puts mDNS and NetBIOS probes
on the LAN. `"all"` must stay opt-in. The 0.2.0 entry in `CHANGELOG.md`
records what changing a default costs, and any further change to one belongs
under **Changed** there.

## The two tools

Both are PySide6 programs beside the package, each with its own `README.md`,
its own `AGENTS.md` carrying the constraints that apply inside it, and its own
`requirements.txt` pinning PySide6 by version and hash.

`tools/poker` builds mDNS and NetBIOS replies with a hostname chosen byte for
byte, previews what this package reads out of them, and can answer a live
resolver. `tools/harness` drives a live resolver instead: one built from every
argument the constructor takes, asked about addresses on a tick so a miss and
the name that follows it are both visible, with the counters, `local_hosts()`,
the ceilings, the two probes and the package's log records all on the window.
They meet in the middle, since the harness in `"all"` mode is exactly what the
poker responder is there to answer.

Three things about them matter at this level:

- **Neither ever becomes a dependency of the package.** Both import `lanname`;
  nothing in `lanname` may import either, and nothing they need may appear in
  `pyproject.toml` here. The root `[tool.setuptools]` names `lanname` as the
  only package, so `tools/` stays out of the wheel.
- **Their suites run separately.** `python -m unittest discover` at the root
  does not descend into `tools/`, which has no `__init__.py` on purpose. Run
  each suite from the tool's own directory, which is what the `poker` and
  `harness` jobs in CI do, alongside that tool's `--selftest`. None of it
  needs PySide6 or anything installed, and none of it sends a packet.
- **Ruff reads their config, not this one.** Each tool has a `[tool.ruff]`
  section of its own declaring a 3.10 floor, and the root `ruff check .`
  covers `tools/` under those settings.

## How the pieces fit

The split worth understanding is between deciding *when* to ask and doing
the asking.

`Resolver.lookup()` never blocks and never resolves. It answers from
`self.static` (hosts file entries, which answer even in `"off"` mode), then
from the TTL cache, and otherwise puts the address on a bounded queue and
returns `None`. `None` means "not known yet", never "has no name". The first
sighting of any address is always a miss, by design, because the intended
caller is draining a socket and cannot wait on a round trip.

`Resolver._resolve()` runs on a worker thread and is the only place that
touches the network. It tries reverse DNS, and only under `"all"`, only for
private addresses, and only for addresses `_on_link()` allows, goes on to
`mdns_reverse()` and `netbios_name()`, reading the mode again before each
probe so that a `set_mode("off")` or `shutdown()` during one probe's wait
stops the next. The two probes share one deadline of `timeout`, mDNS taking
at most half and NetBIOS the remainder, so that an address answering nothing
costs a worker one timeout rather than two; the comment there argues for the
split, which exists so a silent link cannot starve NetBIOS of the budget.
`_on_link()` is `local_networks` and defaults to allowing everything, because
there is no portable way to read the machine's own interface prefixes:
nothing in `socket` or `ipaddress` reports one, and `getifaddrs` and
`GetAdaptersAddresses` would each need their own `ctypes` struct layout.
`_resolve()` returns the name unshortened; `_work()` shortens it under
`self._lock` before the cache write, which is what keeps `set_fqdn()` from
being undone by a lookup in flight.
`_work()` also drops, without resolving, anything queued before the mode went
`"off"` or the resolver shut down.

Everything keyed by an address is bounded, because those keys come off a
network and are therefore controlled by other hosts: `RESOLVER_CACHE_MAX`,
`MAX_OBSERVED_HOSTS`, `MAX_NAMES_PER_HOST`, `MAX_ADDR_KIND_CACHE`, and the
4,096 slot work queue that drops rather than blocking. The cache is an
`OrderedDict` so it can evict its oldest entry instead of clearing itself:
clearing it would send every active host back through resolution at once,
which under `"all"` is a burst of probes onto the LAN. `set_fqdn()` is the
one place that clears it wholesale, and only because every cached name was
shortened on the way in.

`_cache` and `_observed` are both behind `self._lock`, and `lookup()` is
safe to call from any thread. `self.stats` is a `Counter` and is safe to
read at any time.

## Logging

DEBUG is where a resolver narrates itself: a line for each thing it does, from
the build and the workers starting through queueing, resolving, caching,
evicting and the probes' queries and replies, to the shutdown and what it
abandoned. Nothing above DEBUG is per address. Three rules hold when adding to
it.

**A name or an address goes in as `%r`.** A name is whatever the answering
host chose, `_checked_name()` is the thing keeping a cursor move or a forged
second line out of it, and the names most worth logging are the ones it
refused. An address is no safer: it is a key that came off a network, and
`ipaddress` accepts any byte but `%` inside an IPv6 scope id, so
`"fd00::1%\nDEBUG ..."` classifies as private and passes every gate in
`lookup()`. `%s` would put either straight into whatever reads the log. The
`peer` a socket hands back is the exception, since the OS formatted it rather
than a caller.

**Log outside `self._lock`.** A handler is arbitrary code and can be slow: the
harness's runs on the GUI thread and appends to a widget. Record what happened
in a local under the lock and log after it, as `lookup()`, `_work()` and
`_start_workers()` do.

**A steady-state answer is not an action.** A cache hit, a static entry and an
address the mode or its kind was never going to ask about are the same line
every time the caller asks, they are already counted in `stats`, and one line
per sighting would bury everything else for a caller draining a busy socket.
State changes are logged; repeated answers are not. `DebugLogging` in the
suite pins both halves of that.

## Testing

**No test in this suite may send a real packet.** Tests of the resolver
replace `Resolver._resolve` with `canned()`, a function that fabricates a
name from the address, or with `gated_resolve()` when they need one that
blocks, and restore it afterwards. Tests of the two probes and of the real
`_resolve()` swap `resolver_mod.socket` for `FakeSocketModule` through
`fake_network()`, so the real parsing runs over bytes the test built and
`gethostbyaddr()` answers from a dict. Any new test must do one or the
other. This is not a style preference: the package's widest mode sends
multicast DNS queries and NetBIOS requests to whatever address it is handed,
so a test that let a real lookup through would put traffic on the machine's
network, on CI runners as much as on a developer's LAN.

Three things to copy from the existing tests rather than reinvent:

- Patch module globals on `lanname.resolver`, not on the `lanname` package.
  The worker reads `RESOLVER_CACHE_MAX` as a module global, so rebinding the
  re-exported copy leaves the real one in place and the test proves nothing.
- Wait for workers with the `drain()` helper, which polls `_pending` and the
  queue, rather than sleeping for a fixed period. It is not enough on its own
  for a test that asserts on a log record: `_work()` writes the cache entry
  under the lock and logs after letting the lock go, so both the things
  `drain()` watches go quiet strictly before the last line of a lookup is
  written. Wait for the record itself as well, which is what `await_line()` in
  `DebugLogging` does. Three of those tests failed about one run in four at a
  short thread switch interval before they did.
- Move time with the `FakeClock` helper rather than sleeping, when what a test
  is checking is a deadline. `time.monotonic()` on Windows can read a tenth of
  a second sleep as slightly less than a tenth, which turns an assertion about
  a budget into a race the suite loses now and then.

Threads are daemons, so a leaked resolver will not hang the suite, but every
test that builds one still registers `self.addCleanup(resolver.shutdown)`,
bar the one exercising the `with` block, where leaving the block does it.

## CI and branches

`.github/workflows/ci.yml` runs lint and types once, the suite across five
Python versions on Ubuntu and four on Windows (3.9 on Windows is excluded
deliberately, and 3.9 on Ubuntu runs on `ubuntu-24.04` rather than
`ubuntu-latest`, which no longer has a 3.9 to install; the reasoning for
both is in the file), a build and install check, and each tool's own suite
and self test, one job apiece. The `gate` job is the single check branch
protection requires, and it fails if any of the five upstream jobs did
anything other than succeed.

CI runs on pull requests, on pushes to `main`, and on manual dispatch, but
not on ordinary branch pushes. `main` takes changes only through a pull
request, so work on a branch and open one; a dispatched run does not enter a
pull request's status check rollup and therefore cannot satisfy the gate.

Releases are tag driven. `.github/workflows/release.yml` fires on `v*` tags
and refuses to publish unless the tag, the version in `pyproject.toml`, and
`lanname.__version__` all agree, so a version bump means editing both places.
It also refuses a tag that is not on `main`, so merge the pull request first
and tag the commit that landed rather than the one on the branch. It refuses,
still before anything is uploaded, a tag whose version has no `CHANGELOG.md`
section, since that section becomes the notes of the GitHub release it
creates after publishing; so a version bump means a changelog entry as well.
Every guard runs in the `build` job, ahead of the upload, because a release
that fails after the upload is already on PyPI with no way to take it back.

## Prose conventions

The existing prose argues for its decisions rather than only stating them,
which is why the comments in `pyproject.toml`, the workflow files and the
test module are as long as they are. When changing something those comments
justify, update the argument, do not just leave it pointing at the old
behaviour. British spelling is used throughout ("behaviour", "licence" for
the noun).
