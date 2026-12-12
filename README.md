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
A call that fails in the client is a `Refusal` too, the same on HTTP and gRPC and in every Permguard SDK: class `unavailable` with code `timeout` when the call's timeout passed, code `unreachable` when the data plane could not be reached.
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
        .header("authorization", "Bearer " + token)
        .build();

try (var client = new Client("https://pdp.example.com", options)) {
    var configuration = client.getConfiguration();
}
```

| Option            | Sets                                                                                                                                                                                              |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `timeout`         | the timeout of every call                                                                                                                                                                         |
| `header`          | a static header, also sent as gRPC metadata; one the SDK or a transport sets itself (`content-type`, `accept`, `host`, `grpc-*`, …) or a binary `*-bin` one is refused when the options are built |
| `httpClient`      | the `HttpClient` used for HTTP                                                                                                                                                                    |
| `httpSslContext`  | the `SSLContext` for `https://`                                                                                                                                                                   |
| `grpcCredentials` | the `ChannelCredentials` for `grpcs://`                                                                                                                                                           |

Every call also has an overload that takes its own timeout.
`getConfiguration` reads the data plane's discovery document.

## Credentials

In production a data plane admits a call only with an access token of its cluster's Authority Plane, issued to a service account whose scopes include `decision.evaluate` on that data plane.
Obtain one with the account's access key and secret key, then send it on every call as `authorization: Bearer <token>`, with the header option above.

```sh
curl -s -u "$PERMGUARD_ACCESS_KEY:$PERMGUARD_SECRET_KEY" \
  -d grant_type=client_credentials \
  https://permguard.example:8443/authority/v1/token | jq -r .access_token
```

A token lasts an hour unless asked shorter: obtain another before it expires.
The development configurations Permguard ships grant `decision.evaluate` to everybody, so the quick start needs no token.
See the [Authority Plane](https://docs.permguard.com/how-it-works/authority-plane) for service accounts, their scopes and keys.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the `pdp.proto` of Permguard `v0.1.34`, the tag [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names: CI fails when the copy in `sdk/src/main/proto` differs from it, and runs the tests against a data plane of that release over HTTP and gRPC.
It covers the decision interface: a request may ask for a signed response with `requestNonce`, and the answer carries the plane's `attestation()` and each decision's `context().evidence()`; the discovery document carries the version, lifecycle, limits and response signing.
The temporal interface, `permguard.api.pdp.temporal.v1alpha1`, is not covered by this SDK.

## Develop

```bash
mvn -f sdk/pom.xml test
mvn -f sdk/pom.xml package
./scripts/third-party-notices.sh --check
```

The repository's version is a placeholder, `0.0.0-SNAPSHOT`: a release takes its version from its tag, so the version to install is the one under Install.

The example in `example/` asks a data plane one question, built on the SDK of this repository:

```bash
scripts/run-example.sh grpc://localhost:7443
```

Maven generates the protobuf and gRPC sources from the checked-in native v1 contract at every build.
`sdk/src/main/proto/permguard/data/v1/pdp.proto` is the canonical contract of the Permguard release `PERMGUARD_CONTRACT` names, with the Java options added; `bash scripts/check-contract.sh sdk/src/main/proto/permguard/data/v1/pdp.proto` checks it.
`bash scripts/e2e-server.sh` starts that release with a ledger the end-to-end test asks (`E2E_HTTP=http://127.0.0.1:7443 E2E_GRPC=grpc://127.0.0.1:7443 mvn -f sdk/pom.xml test -Dtest=DataPlaneE2E`); `E2E_PORT_OFFSET` moves its ports when another server holds them.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Java and the Java logo are trademarks of Oracle and/or its affiliates, shown only to name the language this SDK is for.
