<!--
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
-->

# Permguard Java SDK

[![Maven Central](https://img.shields.io/maven-metadata/v?metadataUrl=https%3A%2F%2Frepo1.maven.org%2Fmaven2%2Fcom%2Fpermguard%2Fpep%2Fpermguard%2Fmaven-metadata.xml&label=maven%20central)](https://central.sonatype.com/artifact/com.permguard.pep/permguard)
[![ci](https://github.com/permguard/sdk-java/actions/workflows/sdk-java-ci.yml/badge.svg)](https://github.com/permguard/sdk-java/actions/workflows/sdk-java-ci.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](https://www.apache.org/licenses/LICENSE-2.0)

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-java/main/assets/readme/hero.png?v=3" alt="Permguard SDK for Java. Ask Permguard, from Java: the official Java client of the Permguard Policy Decision Point, Java 17 or newer, over HTTP or gRPC, Apache-2.0. Beside it, a Java window creates a client for grpc://localhost:7443 and evaluates whether the User alice may read in the ledger main-ledger of the zone acme; the answer is permit." width="820">
</p>

<p align="center">
  <a href="https://github.com/permguard/permguard"><b>Permguard</b></a> ·
  <a href="https://docs.permguard.com/"><b>Documentation</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#develop"><b>Develop</b></a>
</p>

**The official Java client of the Permguard Policy Decision Point.**

Before your code acts, it asks Permguard whether a subject may perform an action on a resource, and Permguard answers from the policies of a ledger.
This SDK is how Java code asks: one client for the native, stateless PDP interface `permguard.api.pdp.native.v1`, over HTTP/JSON or gRPC, with the same request and the same answer on both.

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-java/main/assets/readme/flow.png?v=2" alt="How a decision is asked. Your Java code asks before it acts: who, User alice; does what, read; on what, Document budget-2026. The Permguard Java SDK, one client with evaluate and evaluateMany, sends it as JSON to an http or https endpoint or over gRPC to a grpc or grpcs endpoint. The Permguard data plane, the PDP of the native v1 interface, decides with the policies of the ledger main-ledger in the zone acme, under the profile gateway, on Cedar, Rego or Dogwood. The answer is a permit, a deny, which is a normal answer, or a Refusal with its class and code." width="820">
</p>

<p align="center"><sub>Your code asks, the SDK carries the question, the data plane decides with the ledger's policies.</sub></p>

## Install

The SDK needs Java 17 or newer, and is published on Maven Central.

Maven:

```xml
<dependency>
    <groupId>com.permguard.pep</groupId>
    <artifactId>permguard</artifactId>
    <version>0.2.0</version>
</dependency>
```

Gradle:

```kotlin
implementation("com.permguard.pep:permguard:0.2.0")
```

The badge above shows the latest release.
The SDK needs a Permguard data plane to ask: by default it listens on port `7443`, for HTTP and gRPC alike.
See the [Permguard repository](https://github.com/permguard/permguard) to run one.

## Quick start

```java
import com.permguard.Client;
import com.permguard.Pdp;
import com.permguard.Refusal;

public final class Check {
    public static void main(String[] args) {
        // grpc:// or grpcs:// speaks gRPC; http:// or https:// speaks JSON.
        try (var client = new Client("grpc://localhost:7443")) {
            var request = Pdp.EvaluateRequest.builder("acme", "main-ledger")
                    .subject(new Pdp.Entity("User", "alice"))
                    .resource(new Pdp.Entity("Document", "budget-2026"))
                    .action(new Pdp.Action("read"))
                    .requestId("example-1")
                    .build();

            var response = client.evaluate(request);
            System.out.println("permitted: " + response.decision());
        } catch (Refusal refusal) {
            System.err.printf("refused: class=%s code=%s message=%s%n",
                    refusal.errorClass(), refusal.code(), refusal.getMessage());
        }
    }
}
```

The same program is in [example](example/src/main/java/com/permguard/example/Check.java); set `PERMGUARD_PDP_URL` to point it at another data plane.

A request that names no `profile` is decided by the ledger's `default` profile: the manifest `permguard init` writes declares it, with one partition, `cedar`.
A ledger whose manifest declares other profiles is asked with the profile's name, and its partition inputs are keyed by that profile's partitions.

### The request

| Builder method          | What it says                                                            |
| ----------------------- | ----------------------------------------------------------------------- |
| `builder(zone, ledger)` | the ledger whose policies decide, in its zone                           |
| `tenant`                | the tenant the zone belongs to; `application` when left out             |
| `profile`               | the profile of the ledger's manifest that selects the partitions to run |
| `subject`               | who asks: a type and an id, with optional properties                    |
| `resource`              | what is acted on: a type and an id, with optional properties            |
| `action`                | what is done: a name, with optional properties                          |
| `context`               | any other fact the policies read                                        |
| `partitionInputs`       | runtime data for the partitions of the profile, see below               |
| `requestId`             | your id for the call, given back in the answer                          |
| `requestNonce`          | asks for a signed response, see below                                   |

### The answer

A deny is not an exception: it is a successful response with `decision() == false`.
Validation, authorization, availability and server failures throw `Refusal`, with their stable `errorClass()` and `code()`.
A call that fails in the client is a `Refusal` too, the same on HTTP and gRPC and in every Permguard SDK: class `unavailable` with code `timeout` when the call's timeout passed, code `connect_failed` when the server could not be reached.
Could not be reached means it never answered: a refused, reset or closed connection, a name that does not resolve, or a TLS handshake that fails.
An interruption of the calling thread is not a refusal.
An answer is read whatever members the data plane adds to it, as gRPC reads unknown fields; a `null` in the context is sent as it is on both transports.

Each decision's `context().evidence()` says how the plane recorded it: its `mode`, its `status` and, once recorded, its `recordId` and `position`.
A request that sets `requestNonce` (base64url without padding, 16 to 64 bytes) asks for a signed response, and the answer carries the plane's `attestation()`: the plane signs only for an authenticated caller, and refuses with `unauthenticated` rather than answer unsigned.
A set nonce is sent as it is on both transports, even an empty one, which the plane refuses rather than take for none; so are an empty `profile` and an empty evaluation `requestId`.

## Partition inputs

Runtime data is addressed to the partition name the ledger's profile declares:

```java
var request = Pdp.EvaluateRequest.builder("acme", "main-ledger")
        .partitionInputs(Map.of(
                "cedar",
                new Pdp.PartitionInput(
                        "permguard.cedar.entities.v1",
                        List.of(Map.of(
                                "uid", Map.of("type", "Team", "id", "engineering"),
                                "attrs", Map.of("active", true),
                                "parents", List.of())))))
        .build();
```

The map key is a partition name from the selected profile.
`type` asserts the partition's input contract; it does not select a policy runtime.

## Many evaluations at once

Set the defaults on the request, list the evaluations, and call `evaluateMany`:

```java
var request = Pdp.EvaluateRequest.builder("acme", "main-ledger")
        .subject(new Pdp.Entity("User", "alice"))
        .evaluations(List.of(
                Pdp.Evaluation.builder()
                        .resource(new Pdp.Entity("Document", "budget-2026"))
                        .action(new Pdp.Action("read"))
                        .requestId("read")
                        .build(),
                Pdp.Evaluation.builder()
                        .resource(new Pdp.Entity("Document", "budget-2026"))
                        .action(new Pdp.Action("update"))
                        .requestId("update")
                        .build()))
        .options(new Pdp.EvaluationOptions(Pdp.EvaluationsSemantic.EXECUTE_ALL))
        .build();

var response = client.evaluateMany(request);
```

An evaluation whose `partitionInputs` is `null` inherits the request's.
An explicit empty map replaces them with no inputs, and the SDK keeps that difference on both transports.

## Endpoints and options

| Endpoint   | Transport                                      |
| ---------- | ---------------------------------------------- |
| `http://`  | JSON over HTTP                                 |
| `https://` | JSON over HTTPS                                |
| `grpc://`  | `permguard.data.v1.PolicyDecisionPoint`        |
| `grpcs://` | `permguard.data.v1.PolicyDecisionPoint` on TLS |

```java
var options = Client.Options.builder()
        .timeout(Duration.ofSeconds(5))
        .resource("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01")
        .credentials(Credentials.fromEnv())
        .build();

try (var client = new Client("grpcs://dp-01.billing.acme.internal:7443", options)) {
    var configuration = client.getConfiguration();
}
```

| Option             | Sets                                                                                                                                                                                                                       |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `resource`         | the data plane's identifier, the destination of every token; required with a credential, never taken from the server                                                                                                       |
| `credentials`      | the one credential the client signs in with, see Credentials                                                                                                                                                               |
| `platformEndpoint` | the Platform Plane's address; `PERMGUARD_PLATFORM_ENDPOINT` when not set                                                                                                                                                   |
| `caFile`           | a PEM file of the authorities every server is checked against, read when the client is built; the JDK's otherwise                                                                                                          |
| `expectIdentifier` | the data plane's certificate must name `resource` as its one URI SAN, else `identity_mismatch` before anything is sent                                                                                                     |
| `timeout`          | the timeout of every call                                                                                                                                                                                                  |
| `header`           | a static header, also sent as gRPC metadata; one the SDK or a transport sets itself (`content-type`, `accept`, `authorization`, `dpop`, `host`, `grpc-*`, …) or a binary `*-bin` one is refused when the options are built |

Every call also has an overload that takes its own timeout.
`getConfiguration` reads the data plane's discovery document.
A server is trusted by its DNS name; a credential is sent only over `https://` and `grpcs://`, never in clear.
`caFile` refuses, with `usage` before any connection, an authority whose name constraints state a URI subtree, permitted or excluded.
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of an attestation CA.
An `http://` or `https://` endpoint may also name a path, where a gateway serves the data plane: `https://gateway.acme.example/billing` sends every call below `/billing`, and its DPoP proofs name that URL; a `grpc://` or `grpcs://` endpoint names none.
With `expectIdentifier` the data plane's certificate must also name `resource` as its URI SAN, on every connection, HTTP and gRPC, so a decision provably comes from that data plane: any other server is refused in the handshake, class `conflict`, code `identity_mismatch`, before a token is asked or a request sent.
The client connects to every Plane itself and reads no proxy, from the environment or the JDK's system properties: a connection is what its listener's profile, its attestation and its DPoP nonce belong to.

## Credentials

The SDK reads a credential from files, obtains the token itself and renews it before it expires.
It reads, at `PERMGUARD_PLATFORM_ENDPOINT`, the Platform Plane's document, `/.well-known/permguard-platform`: the Authority Plane's address and the issuer its tokens carry, once at the first call and again every five minutes.
It asks the token at that Authority Plane, for the `resource` the client is given, and holds it until a third of its lifetime is left.

| Credential  | Environment                                                             | In code                                   |
| ----------- | ----------------------------------------------------------------------- | ----------------------------------------- |
| Access key  | `PERMGUARD_SECRET_KEY_FILE`: the key file `authority keys create` wrote | `Credentials.fromSecretKeyFile(path)`     |
| Certificate | `PERMGUARD_TLS_CERT_FILE`, `PERMGUARD_TLS_KEY_FILE`                     | `Credentials.fromFiles(cert, key)`        |
| SPIFFE      | `SPIFFE_ENDPOINT_SOCKET`: the Workload API                              | `Credentials.fromSpiffe(socket, id)`      |
| Token       | none: a token given by the caller, never renewed                        | `Credentials.fromToken(token)`            |

`Credentials.fromEnv()` takes the one credential the environment names, and refuses none or two with the code `usage`.
These are the only variables the SDK reads, the same in every Permguard SDK: a SPIFFE ID is named in code, `Credentials.fromSpiffe(socket, id)`, when the socket gives more than one SVID.
A secret key file or a private key is read only as the Permguard CLI reads its secret key file: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.
A given token is an access key's bearer for one data plane: it must be an access token (`typ` `at+jwt`) without `cnf`, whose `aud` is the `resource`, which is required with it; any other is refused before anything is sent.
An access key file is the one `permguard authority keys create` writes, with its `access_key:` and `secret_key:` lines.
A certificate is PEM, its chain after it, and its one URI SAN is the client's identifier, such as `permguard://acme.com/global/eu-west-1/application/orders`; its key is PEM, PKCS#8 for EC P-256, P-384, Ed25519 and RSA, PKCS#1 for RSA.
An X.509-SVID is read from the SPIFFE Workload API at `unix:///…` on Linux, or `tcp://host:port`, and fetched again at half its validity; `id` names the SVID to take when the socket gives more than one.
Every file is read again when it changes.

The token takes the profile of the listener, learnt from the TLS handshake:

| Credential        | Listener in TLS                                              | Listener in mutual TLS                                    |
| ----------------- | ------------------------------------------------------------ | --------------------------------------------------------- |
| Certificate, SVID | `authorization: DPoP` and a `dpop` proof signed with its key | `authorization: Bearer`, the same certificate on the wire |
| Access key, token | `authorization: Bearer`                                      | refused `tls_client_certificate_required`                 |

A DPoP proof carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors: an EC P-256 or P-384 key signs `ES256` or `ES384`, an Ed25519 key `EdDSA`, an RSA key `PS256`.
Over HTTP the client speaks HTTP/2, one connection to the data plane that every call shares; the JDK tells no client which connection a request took, so a connection it replaced costs one retry.
A token is held only when it is the one asked: of the profile asked, bound to the key or the certificate shown, for the `resource`, from the issuer the Platform Plane publishes; any other is refused `unauthenticated` and never sent.
A new certificate or SVID is a new token and a new connection; an attestation past its `notAfter` gets no new token, and the token held serves until it ends, as it does while the Authority Plane cannot give another.

The development configurations Permguard ships grant `decision.evaluate` to every caller on their plaintext listener, so the quick start needs no credential.
See the [Authority Plane](https://docs.permguard.com/how-it-works/authority-plane) for identities, rights and access keys.

## Identifiers, references and selectors

`Identifier`, `Prefix`, `Reference`, `Resource` and `Selector` read and write Permguard's names in their one canonical form, and refuse any other spelling with the code `invalid_argument`, or `invalid_selector` for a selector.

```java
var reference = Reference.parse(
        "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery");
var selector = Selector.parse("plane/data/tenant/application/profile/native/*");
boolean covered = selector.covers(Resource.parse(
        "plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010"));
```

Below the tenant, a Control or Data Plane's resource sits in the resource profile `profile/native`, the only one: another profile, none where a zone follows, or `profile/*` is refused, never read as `native`.
The SDK reads the shared vectors of Permguard's contracts, `identifiers.json`, `selectors.json` and `dpop.json`, in its tests.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `sdk/src/main/proto`, its shared vectors of identifiers, selectors and DPoP proofs, in `sdk/src/test/resources/vectors`, and its registry of stable codes, in `sdk/src/test/resources/contracts`.
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane over HTTP and gRPC, on TLS and mutual TLS, with a certificate and with an access key.
An answer that does not read as the contract's, the data plane's, the Platform Plane's document or the Authority Plane's token answer, is refused `malformed_response`, class `unavailable`.
It covers the decision interface: a request may ask for a signed response with `requestNonce`, and the answer carries the plane's `attestation()` and each decision's `context().evidence()`; the discovery document carries the version, lifecycle, limits and response signing.
The temporal interface, `permguard.api.pdp.temporal.v1alpha1`, is not covered by this SDK.

## Develop

```bash
mvn -f sdk/pom.xml test
mvn -f sdk/pom.xml package
./scripts/third-party-notices.sh --check
bash scripts/check-contract.sh
```

The repository's version is a placeholder, `0.0.0-SNAPSHOT`: a release takes its version from its tag, so the version to install is the one under Install.

The example in `example/` asks a data plane one question, built on the SDK of this repository:

```bash
scripts/run-example.sh grpc://localhost:7443
```

With `PERMGUARD_DATA_PLANE`, the data plane's identifier, it signs in with the credential the environment names, and `PERMGUARD_TLS_CA_FILE` names the certificates the servers are trusted under.

Maven generates the protobuf and gRPC sources from the checked-in native v1 contract at every build.
`sdk/src/main/proto/permguard/data/v1/pdp.proto` is the canonical contract of the Permguard `PERMGUARD_CONTRACT` names, with the Java options added; `bash scripts/check-contract.sh` checks it and the shared vectors.
`scripts/e2e-server.sh` runs that Permguard, from `PERMGUARD_BIN`, its release or its source, with a ledger and a service account the end-to-end test asks:

```bash
scripts/e2e-server.sh prepare /tmp/permguard
scripts/e2e-server.sh serve /tmp/permguard      # in another terminal
scripts/e2e-server.sh setup /tmp/permguard
set -a; . /tmp/permguard/e2e.env; set +a
mvn -f sdk/pom.xml test -Dtest=DataPlaneE2E
```

`E2E_PORT_OFFSET` moves its ports when another server holds them.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Java and the Java logo are trademarks of Oracle and/or its affiliates, shown only to name the language this SDK is for.
