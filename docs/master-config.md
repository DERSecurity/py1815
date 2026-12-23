# Configuring the master

Every setting of `py1815-master` can be kept in one JSON file. The most
common ones also have a command-line flag, and a flag overrides the file. The
rest are set in the file only; [Command-line flags](#command-line-flags) lists
which have a flag.

## Quick start

Print a complete configuration, edit it, and run with it:

```bash
py1815-master config --outstation lab=192.0.2.10:20000 --out master.json
# edit master.json
py1815-master console --config master.json
```

`py1815-master config` prints every setting with its default filled in, so the
file shows everything that can be changed. `console`, `serve`, `evaluate` and `config` all
take `--config FILE`.

## The file

```json
{
  "allow_control": false,
  "bind": null,
  "tables": null,
  "connect_wait": 0.0,
  "capture": null,
  "capture_max_mb": 100.0,
  "capture_keep": 10,
  "log_file": null,
  "log_max_mb": 10.0,
  "log_keep": 5,
  "log_level": "info",
  "evaluate": {
    "settle": 5.0,
    "curves": null,
    "checks": null,
    "report": null,
    "allow_deviations": false
  },
  "defaults": {
    "port": 20000,
    "outstation_address": 1024,
    "master_address": 1,
    "response_timeout": 5.0,
    "read_retries": 0,
    "connect_timeout": 5.0,
    "tls": null,
    "connect": true,
    "reconnect": 5.0,
    "level": 2,
    "confirm": true,
    "manual": false,
    "profile": false,
    "device_profile": null,
    "tasks": {
      "startup": true,
      "clear_restart": true,
      "write_time": true,
      "enable_unsolicited": [],
      "events_when_indicated": true,
      "integrity_on_overflow": true,
      "time_procedure": null,
      "event_follow_ups": 3
    },
    "repeat": {
      "integrity": null,
      "events": null,
      "outputs": "with_integrity"
    }
  },
  "outstations": [
    {"name": "lab", "host": "192.0.2.10"},
    {"name": "bench", "host": "192.0.2.11", "port": 20001, "manual": true}
  ]
}
```

It has three parts:

- **Top-level settings** apply to the whole master.
- **`defaults`** holds the settings every outstation starts with.
- **`outstations`** lists the outstations. Each entry needs `name` and `host`.
  Any other setting in the entry overrides the default for that outstation.

Every setting is optional. A file that only lists outstations is valid.

## Top-level settings

| Setting | Default | Meaning |
|---|---|---|
| `allow_control` | `false` | Allow operations and tasks that write to an outstation: outputs, counters, clock and restart indication. See [Commanding](master-api.md#commanding) |
| `bind` | `null` | Address and port to listen on. `null` uses the command's default: `127.0.0.1:8815` for `console`, `127.0.0.1:8816` for `serve` |
| `tables` | `null` | Path of the IEEE 1815.2 profile tables file, for outstations with `profile` set. `null` uses the usual locations |
| `connect_wait` | `0` | Seconds to keep trying to reach an outstation that is not there at startup. `0` tries once |
| `capture` | `null` | Path of a pcap file to write every frame of every outstation to, as it is sent or received. The file is created, or emptied if it exists, when the master starts. `null` writes no file. See [Captures](master.md#captures) |
| `capture_max_mb` | `100` | Start a new capture file once the current one reaches this many megabytes. The full one is renamed `master.1.pcap` for a `capture` of `master.pcap` |
| `capture_keep` | `10` | Older capture files to keep. `0` keeps only the current one |
| `log_file` | `null` | Path of a file to write the log to, as well as the terminal. `null` logs to the terminal only. See [Running for days](master.md#running-for-days) |
| `log_max_mb` | `10` | Start a new log file once the current one reaches this many megabytes. The full one is renamed `master.log.1` |
| `log_keep` | `5` | Older log files to keep, at least 1 |
| `log_level` | `"info"` | The lowest level written to the log file: `debug`, `info` or `warning` |

The console's token is not in the file, because it is a secret. Give it with
`--token` or the `PY1815_MASTER_TOKEN` environment variable. The same goes for
the password of a TLS key: see [`tls`](#tls).

## Evaluation settings

These go in `evaluate`, and are used by `py1815-master evaluate` only. See
[Evaluating an outstation](master-evaluate.md).

| Setting | Default | Meaning |
|---|---|---|
| `settle` | `5` | Seconds a check waits for the outstation to reach a state it was commanded to |
| `curves` | `null` | How many curves the outstation stores. `null` finds out by selecting each in turn |
| `checks` | `null` | The checks to run, as a list of identifiers or sets. `null` runs all of them |
| `report` | `null` | Path of a file to write the report to as JSON. `null` writes no file |
| `allow_deviations` | `false` | Run the checks that have the master break a protocol rule on purpose. See [The deviation set](master-evaluate.md#the-deviation-set) |

## Outstation settings

These go in `defaults`, in an outstation's entry, or both.

| Setting | Default | Meaning |
|---|---|---|
| `name` | required | The name used in the console and the API. Not allowed in `defaults` |
| `host` | required | Host name or address. Not allowed in `defaults` |
| `port` | `20000` | TCP port |
| `outstation_address` | `1024` | The outstation's DNP3 link address |
| `master_address` | `1` | The master's DNP3 link address |
| `response_timeout` | `5` | Seconds to wait for a response, and for each further fragment |
| `read_retries` | `0` | Times a read that times out with nothing received is sent again, under the same sequence number. Up to 10. No other request is ever sent again |
| `connect_timeout` | `5` | Seconds to wait for the TCP connection, and the TLS handshake |
| `tls` | `null` | Connect over TLS with these files, or `null` for plain TCP. See [`tls`](#tls) |
| `connect` | `true` | Connect when the master starts |
| `reconnect` | `5` | Seconds between reconnection attempts after a lost connection. `null` disables reconnection |
| `level` | `2` | The DNP3 subset level of the outstation: `2`, `3` or `4`. The master sends no request above it, and an evaluation reports the checks of a higher level as not applicable. See [Subset levels](master.md#subset-levels) |
| `confirm` | `true` | Confirm response fragments that ask for confirmation |
| `manual` | `false` | Send only what is asked for. Disables every task and confirmation, whatever `tasks` and `confirm` say |
| `profile` | `false` | The outstation is an IEEE 1815.2 DER: name its points from the profile tables, and offer the [DER profile's operations](master-api.md#the-der-profile) |
| `device_profile` | `null` | Path of the outstation's DNP3 Device Profile document, which [`der.compare`](master-api.md#the-der-profile) compares what it serves with and [`der.document`](master-api.md#a-device-profile-document-laid-out) lays out for reading. Read when the master starts |
| `tasks` | see below | The [automatic tasks](master.md#what-it-does-without-being-asked) |
| `repeat` | see below | Scans repeated on a schedule |

### `tasks`

| Setting | Default | Meaning |
|---|---|---|
| `startup` | `true` | On connect and after a reported restart: run an integrity poll. On connect, when `enable_unsolicited` names a class, a request to disable unsolicited reporting is sent first |
| `clear_restart` | `true` | Clear the restart indication when a response sets it. Runs only when `allow_control` is on |
| `write_time` | `true` | Write the time when a response asks for it. Runs only when `allow_control` is on |
| `enable_unsolicited` | `[]` | Event classes (1, 2, 3) to enable unsolicited reporting for after startup. Empty means the master does not use unsolicited reporting with the outstation, and sends no request to enable or disable it |
| `events_when_indicated` | `true` | Poll for events when a response says some are waiting |
| `integrity_on_overflow` | `true` | Run an integrity poll when a response reports an event buffer overflow |
| `time_procedure` | `null` | How `write_time` sets the clock. `null` writes the master's time as it stands; `"lan"` and `"non_lan"` follow the procedures of IEEE 1815-2012 10.3.3, which correct for the time the request takes |
| `event_follow_ups` | `3` | Event polls made at once, one after another, while a poll's own response still says events are waiting. `0` leaves them for the next response that says so |

### `repeat`

| Setting | Default | Meaning |
|---|---|---|
| `integrity` | `null` | Seconds between integrity polls. `null` means not repeated |
| `events` | `null` | Seconds between event polls. `null` means not repeated |
| `outputs` | `"with_integrity"` | Seconds between reads of output status, `"with_integrity"` to read it as often as the integrity poll, or `null` for never. An integrity poll does not include output status |

### `tls`

| Setting | Default | Meaning |
|---|---|---|
| `ca` | `null` | A PEM file of the authorities the outstation's certificate is checked against. `null` uses the system's own |
| `certificate` | `null` | The master's certificate, in PEM, with its chain if it has one |
| `key` | `null` | The master's private key, in PEM, when it is not in the certificate's file |
| `server_name` | `null` | The name the outstation's certificate is checked against, when it is not `host` |
| `min_version` | `null` | The lowest TLS version, `"1.2"` or `"1.3"`. `null` means 1.2 |
| `max_version` | `null` | The highest TLS version, `"1.2"` or `"1.3"`. `null` means 1.3 |
| `ciphers` | `null` | TLS 1.2 cipher suites by OpenSSL name, such as `["ECDHE-ECDSA-AES128-GCM-SHA256"]`. Each entry names one suite; a group name such as `HIGH` is refused. A CCM8 suite lowers OpenSSL's security level to 0, which it needs |
| `ciphersuites` | `null` | TLS 1.3 cipher suites by IANA name, most preferred first, such as `["TLS_AES_256_GCM_SHA384"]` |
| `groups` | `null` | Key-exchange groups, most preferred first, such as `["X25519MLKEM768", "secp256r1"]` |
| `sigalgs` | `null` | Signature schemes the master offers and accepts, such as `["mldsa65", "ecdsa_secp256r1_sha256"]` |
| `pqc` | `false` | Post-quantum only: TLS 1.3 with ML-KEM key exchange and ML-DSA signatures. See [Post-quantum TLS](#post-quantum-tls) |

An outstation that listens with TLS usually requires a certificate of the
master, as this library's does, so give `certificate` and `key`. A key that is
encrypted is opened with the password in the `PY1815_MASTER_KEY_PASSWORD`
environment variable; the password is never a setting, so `py1815-master
config` never prints it.

```json
"defaults": {
  "tls": {"ca": "lab-ca.pem", "certificate": "master.pem", "key": "master.key"}
},
"outstations": [
  {"name": "lab", "host": "192.0.2.10", "tls": {"server_name": "inverter.lab"}},
  {"name": "bench", "host": "192.0.2.11", "tls": null}
]
```

`tasks`, `repeat` and `tls` are merged with the defaults. An outstation entry
that sets `"tasks": {"startup": false}` changes that one task and keeps the
rest, and one that sets `"tls": null` connects over plain TCP.

#### The TLS policy

`min_version`, `max_version`, `ciphers`, `ciphersuites`, `groups` and
`sigalgs` decide what the master offers in the handshake. A setting left out,
or `null`, keeps the default: Python's and OpenSSL's own lists. A list that is
given replaces the default list for that setting completely. It never adds to
it, so `"groups": ["X25519MLKEM768"]` offers that one group and nothing else.
An empty list is refused; leave the setting out instead.

A name OpenSSL does not know is refused when the connection's context is made,
with an error that names the setting and the name. No setting is ignored:

- `ciphersuites`, `groups` and `sigalgs` need Python 3.15 or later. On an
  older Python the master refuses to connect and says so.
- `pqc` needs Python 3.15 or later with OpenSSL 3.5 or later.

`py1815-master poll` prints what the handshake agreed, and the master logs it
at INFO for each TLS connection it makes:

```text
dnp3 master: TLS with lab at 192.0.2.10:20000: version TLSv1.3, suite TLS_AES_256_GCM_SHA384, group X25519MLKEM768, server signature mldsa65, client signature mldsa65
```

The group and the signature schemes are reported on Python 3.15 or later.

#### Post-quantum TLS

`"pqc": true` restricts the connection to TLS 1.3 with ML-KEM key exchange
(FIPS 203) and ML-DSA signatures (FIPS 204):

- **Version.** TLS 1.3 only. `min_version` or `max_version` set to `"1.2"`
  is refused, and so is `ciphers`, which names TLS 1.2 suites.
- **Groups.** `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`
  unless `groups` is given. A list that is given may name only those and
  `MLKEM512`, `MLKEM768` and `MLKEM1024`.
- **Signature schemes.** `mldsa87`, `mldsa65` and `mldsa44` unless `sigalgs`
  is given. A list that is given may name only those.
- **Suites.** `TLS_AES_256_GCM_SHA384` unless `ciphersuites` is given. Any
  TLS 1.3 suite may be given.
- **Certificate.** The master's `certificate` must have an ML-DSA key
  (ML-DSA-44, -65 or -87). Any other key is refused before the master
  connects, with the file and its key algorithm in the error. The
  outstation's certificate, and the authority's, must be ML-DSA too, since the
  master accepts no other signature.

An outstation that cannot do this fails the handshake, and the master reports
the connection as failed.

```json
"defaults": {
  "tls": {
    "ca": "pqc-ca.pem",
    "certificate": "master-mldsa.pem",
    "key": "master-mldsa.key",
    "pqc": true
  }
}
```

## Command-line flags

A flag that is given overrides the file. The flags that describe an outstation
change `defaults`, so an outstation entry that sets the same thing keeps its
own value.

| Flag | Setting |
|---|---|
| `--allow-control` | `allow_control` |
| `--bind ADDRESS:PORT` | `bind` |
| `--tables FILE` | `tables` |
| `--connect-wait SECONDS` | `connect_wait`: the service's `connect` keeps trying for this long, once a second |
| `--capture FILE` | `capture` |
| `--capture-max-mb MB` | `capture_max_mb` |
| `--capture-keep FILES` | `capture_keep` |
| `--log-file FILE` | `log_file` |
| `--log-max-mb MB` | `log_max_mb` |
| `--log-keep FILES` | `log_keep` |
| `--log-level LEVEL` | `log_level` |
| `--settle SECONDS` | `evaluate.settle`. `evaluate` only, as are the next four |
| `--curves N` | `evaluate.curves` |
| `--check NAME` | Replaces `evaluate.checks` with the checks named. May be repeated |
| `--report FILE` | `evaluate.report` |
| `--allow-deviations` | `evaluate.allow_deviations` |
| `--outstation NAME=HOST:PORT` | Adds an entry to `outstations`. May be repeated |
| `--outstation-address N` | `defaults.outstation_address` |
| `--master-address N` | `defaults.master_address` |
| `--read-retries N` | `defaults.read_retries` |
| `--level 2\|3\|4` | `defaults.level` |
| `--tls-ca FILE` | `defaults.tls.ca` |
| `--tls-certificate FILE` | `defaults.tls.certificate` |
| `--tls-key FILE` | `defaults.tls.key` |
| `--tls-server-name NAME` | `defaults.tls.server_name` |
| `--tls-min-version 1.2\|1.3` | `defaults.tls.min_version` |
| `--tls-max-version 1.2\|1.3` | `defaults.tls.max_version` |
| `--tls-ciphers NAMES` | `defaults.tls.ciphers`. Names separated by commas or colons, as are the next three |
| `--tls-ciphersuites NAMES` | `defaults.tls.ciphersuites` |
| `--tls-groups NAMES` | `defaults.tls.groups` |
| `--tls-sigalgs NAMES` | `defaults.tls.sigalgs` |
| `--tls-pqc` | `defaults.tls.pqc` |
| `--reconnect SECONDS` | `defaults.reconnect`. `0` means never |
| `--manual` | `defaults.manual` |
| `--profile` | `defaults.profile` |
| `--device-profile FILE` | `defaults.device_profile` |
| `--unsolicited 1,2,3` | `defaults.tasks.enable_unsolicited` |
| `--integrity-interval SECONDS` | `defaults.repeat.integrity` |
| `--event-interval SECONDS` | `defaults.repeat.events` |
| `--output-interval SECONDS` | `defaults.repeat.outputs`. `0` means never |

To check a file, or to see the result of a file plus flags, print it:

```bash
py1815-master config --config master.json --reconnect 1
```

## Errors

A setting that does not exist, or a value of the wrong type, stops the master
before it starts. The message says where the problem is:

```text
defaults.prot is not a setting; expected one of name, host, port, ...
outstations[1].port must be a whole number from 1 to 65535
outstations[2].name 'lab' is used more than once
```

The outstation has the same arrangement. See
[Configuring the outstation](der-config.md).

## From Python

```python
from py1815.master.config import MasterConfig

config = MasterConfig.load("master.json")
for outstation in config.outstations:
    print(outstation.name, outstation.host, outstation.reconnect)
print(config.render())
```
