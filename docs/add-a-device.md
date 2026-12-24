# Add a device

A connector teaches the relay to read one kind of device. This page takes you from an empty
folder to a connector of your own that passes the safety checks. You need Go 1.27.5 or newer,
and no device.

## 1. Run the example

```sh
git clone https://github.com/besfort-ai/relay
cd relay
go test -v ./connectors/example
```

You should see `PASS` for `secrets`, `audit` and `read-only`.

[example.go](../connectors/example/example.go) is a whole connector: it reads the ports and the
version of a made-up device. [example_test.go](../connectors/example/example_test.go) has the simulated
device and starts the checks.

## 2. Make it yours

Copy the folder and give it the name of your device, in lowercase. Here it is `acme`:

```sh
cp -r connectors/example connectors/acme
cd connectors/acme
mv example.go acme.go
mv example_test.go acme_test.go
```

In both files replace `example` by `acme`, and `"Example"` by what people call this kind of device. Then `go test -v .` must pass again.

Now change it step by step: the addresses it reads, the tools, and what the simulated device
answers. The name of a tool says what it does, not whose device it is. Use made-up answers in the form of the real ones. Real answers hold names, addresses and
keys of a real network, so they don't belong in this repository.

## 3. What the checks want

`connectortest.Run` puts your connector and the simulated device behind the real relay and looks
at what the AI client, the audit file and the device see:

| Check | Your connector must |
|---|---|
| `secrets` | leave out passwords and keys, and never quote the device or its own credential in an error |
| `audit` | ask the device for a tool only during its call, so that every request belongs to an audit line, and name the device with `sdk.Asks` before the first request |
| `read-only` | send only `GET` requests, only to the addresses in `ReadPaths`, with nothing after the `?` that isn't in `Query` |

They can't check everything. These points need tests of your own, and the example has one for each:

- **The address:** take nothing but `https://host[:port]`, and no empty credential. With `http://`
  the credential would go over the network unencrypted.
- **`Check` in `Devices`:** the relay calls it by itself, outside of a tool call, to see whether the
  device answers. So it has no audit line, and the shared checks don't run it. Test that it only
  reads, and only what it needs.
- **What an answer means:** a missing or cut list is an error and never an empty list. "No rules" and
  "the rules didn't arrive" are not the same. A missing value is unknown, not "off" or 0.

The example has one device. One connector holds all devices of its kind, so when there can be
several, a tool takes the argument `device`, as in the
[FortiGate connector](../connectors/fortigate/connector.go). `Devices` lists all of them for
`list_devices`.

When your device doesn't speak HTTP, `Serve` in the simulation translates, as in the
[test of the Active Directory connector](../connectors/activedirectory/connector_test.go).
When it isn't read with `GET` requests, the `read-only` check needs a test of its own, too. Say so in
an issue before you start.

## 4. Add it to the program

1. An entry for its settings in `internal/config/config.go`. The credential is a reference, never
   the secret itself.
2. `loadDevices` and `cmdCheck` in `cmd/besfort/main.go`, and the calls of `mcpserver` there and in
   `connect.go`.
3. Your device in the [README](../README.md) under "What works today", and your tools in
   [tools.md](tools.md).

Then `make fast` must pass. [CONTRIBUTING.md](../CONTRIBUTING.md) says how to send a pull request.
