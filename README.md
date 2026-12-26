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
| `tenant`                | the zone's tenant, `platform` or an Account ID; `platform` if left out  |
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
        .resource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01")
        .credential(Credential.fromEnv())
        .build();

try (var client = new Client("grpcs://dp-01.billing.acme.internal:7443", options)) {
    var configuration = client.getConfiguration();
}
```

| Option             | Sets                                                                                                                                                                                                                       |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `resource`         | the data plane's identifier, the destination of every token; required with a credential, never taken from the server                                                                                                       |
| `credential`       | the one credential the client proves itself with, see Credential                                                                                                                                                           |
| `platformEndpoint` | the Platform Plane's address, where a built-in credential reads the Authority Plane; `PERMGUARD_PLATFORM_ENDPOINT` when not set                                                                                            |
| `caFile`           | a PEM file of the authorities every server is checked against, read when the client is built; the JDK's otherwise                                                                                                          |
| `expectIdentifier` | the data plane's certificate must name `resource` as its one URI SAN, else `identity_mismatch` before anything is sent                                                                                                     |
| `timeout`          | the timeout of every call                                                                                                                                                                                                  |
| `header`           | a static header, also sent as gRPC metadata; one the SDK or a transport sets itself (`content-type`, `accept`, `authorization`, `dpop`, `host`, `grpc-*`, …) or a binary `*-bin` one is refused when the options are built |

Every call also has an overload that takes its own timeout.
`getConfiguration` reads the data plane's discovery document.
A server is trusted by its DNS name; a credential is sent only over `https://` and `grpcs://`, never in clear.
`caFile` refuses, with `usage` before any connection, an authority whose name constraints state a URI subtree, permitted or excluded.
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of an Identity Source's CA.
An `http://` or `https://` endpoint may also name a path, where a gateway serves the data plane: `https://gateway.acme.example/billing` sends every call below `/billing`, and its DPoP proofs name that URL; a `grpc://` or `grpcs://` endpoint names none.
With `expectIdentifier` the data plane's certificate must also name `resource` as its URI SAN, on every connection, HTTP and gRPC, so a decision provably comes from that data plane: any other server is refused in the handshake, class `conflict`, code `identity_mismatch`, before a token is asked or a request sent.
The client connects to every Plane itself and reads no proxy, from the environment or the JDK's system properties: a connection is what its listener's profile, its certificate and its DPoP nonce belong to.

## Credential

The SDK reads a credential, obtains the token itself and renews it before it expires.
A built-in credential reads, at `PERMGUARD_PLATFORM_ENDPOINT`, the Platform Plane's document, `/.well-known/permguard-platform`: the Authority Plane's address and the issuer its tokens carry, once at the first call and again every five minutes.
Of the Platform Plane's document the SDK checks what the specification asks a client, the same in every Permguard SDK: its `version`, 1, its `org` and `partition`, and the Authority Plane's `identifier`, of that org and partition, `url`, an `https://` address, and `issuer`; it ignores every other member.
It holds the Authority Plane it read first: a later document that names another is another installation, never followed, and nothing is sent toward it; a new address or issuer of the one held applies at once.
Before it asks a token, the SDK refuses with `usage` a `resource` outside the Authority Plane's org and partition, so no credential is ever shown to another installation.
It asks the token at that Authority Plane, for the `resource` the client is given, and the client holds it until a third of its lifetime is left.

| Credential                 | Environment                                                                               | In code                                                                         |
| -------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| Certificate                | `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY`, and `PERMGUARD_CREDENTIAL_CHAIN` | `Credential.fromFiles(cert, key)`, `fromFiles(cert, key, chain)`                |
| SPIFFE                     | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, and `PERMGUARD_CREDENTIAL_SPIFFE_ID`                | `Credential.fromSpiffe()`, `fromSpiffe(socket)`, `fromSpiffe(socket, spiffeId)` |
| JWT of an `oidc` source    | `PERMGUARD_CREDENTIAL_JWT_FILE`                                                           | `Credential.fromJwtFile(path)`, `fromJwtProvider(provider)`                     |
| Token given, never renewed | none: given by the caller with the key it is bound to                                     | `Credential.fromToken(token, proofKey)`, `fromToken(token, certificate)`        |

`Credential.fromEnv()` takes the one credential the environment names, and refuses none, or more than one, with the code `usage`, naming the variables.
These are the variables a Host and the Permguard CLI read for theirs, the same in every Permguard SDK; `SPIFFE_ENDPOINT_SOCKET` alone is no credential.
`PERMGUARD_CREDENTIAL_CHAIN` names the intermediates when the certificate chains to its Identity Source's CA through some, and `PERMGUARD_CREDENTIAL_SPIFFE_ID` the SVID to take when the Workload API gives more than one.

A certificate is PEM, its chain after it or in the chain file; its key is PEM, PKCS#8 for EC P-256, P-384, Ed25519 and RSA, PKCS#1 for RSA.
Its one `permguard://` URI SAN is the Permguard ID it proves, such as `permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders`, and its `client_id` at the token endpoint, as an SVID's SPIFFE ID is its.
A certificate an external PKI names by its own names alone, DNS names or a URI of its own, carries no Permguard ID: it is sent without a `client_id`, and its Identity Source's mapping rules name it at the Authority Plane.
A certificate naming two Permguard IDs is refused when the credential is made: a credential proves one.
An X.509-SVID is read from the SPIFFE Workload API at `unix:///…` on Linux, or `tcp://host:port`, and fetched again at half its validity.
`Credential.fromSpiffe()`, or a `null` socket, reads the Workload API's address from `SPIFFE_ENDPOINT_SOCKET`, as every SPIFFE library does: the code chose SPIFFE, the variable only says where it is.
Neither is refused `usage`, naming both.
A JWT file holds one JWT of an `oidc` Identity Source, read when the credential is made, so a missing file or one that holds no JWT is refused then, and again for each token, as its issuer's agent keeps it fresh; a provider is a `Supplier<String>` of the application, asked for each token.
The JWT is presented at the token endpoint as a client assertion (RFC 7523) with a DPoP proof of a key the credential makes once, in memory; a JWT is spent there, and one already used is refused `invalid_client`, to be replaced.
A given token is an access token (`typ` `at+jwt`) with an `exp` and an `aud`, a string or an array of one: a `DPoP` one with the `ProofKey` of its `cnf.jkt`, or a certificate-bound one with the `Credential.Certificate` of its `cnf.x5t#S256`; any other is refused `usage` when it is given.
Both are objects in memory, never a file's path: where the key comes from, a file, a key store, a vault or a hardware module, is yours, and `ProofKey.of(privateKey, publicKey)` and `new Credential.Certificate(chain, privateKey)` take what you read, as `ProofKey.of(pair.getPrivate(), pair.getPublic())` takes a `KeyPair`.
Before anything is sent it is refused `usage` when its `aud` is not the `resource`, `usage` when it is certificate-bound and the listener runs TLS, and `unauthenticated` once it has expired.
A private key or a JWT file is read only as the Permguard CLI reads its credential's files: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.
A certificate, its key and its chain are read when the credential is made, so a missing or unreadable file is refused `usage` then, and again when any changes; while what is read holds no certificate and its key, as halfway through a replacement, the certificate held serves until it expires.

The token takes the profile of the listener, learnt from the TLS handshake:

| Credential                      | Listener in TLS                                                    | Listener in mutual TLS                                    |
| ------------------------------- | ------------------------------------------------------------------ | --------------------------------------------------------- |
| Certificate, SVID               | `authorization: DPoP` and a `dpop` proof signed with its key       | `authorization: Bearer`, the same certificate on the wire |
| JWT, a `DPoP` token given       | `authorization: DPoP` and a `dpop` proof signed with its proof key | refused `tls_client_certificate_required`                 |
| A certificate-bound token given | refused `usage`: a TLS listener cannot check the certificate       | `authorization: Bearer`, the certificate on the wire      |

A credential without a certificate is refused toward a listener that asks for one before anything is sent.
A DPoP proof carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors: an EC P-256 or P-384 key signs `ES256` or `ES384`, an Ed25519 key `EdDSA`, an RSA key `PS256`.
Over HTTP the client speaks HTTP/2, one connection to the data plane that every call shares; the JDK tells no client which connection a request took, so a connection it replaced costs one retry.
A token is sent only when it is the one asked: of the scheme asked, bound to the proof key or the certificate shown, not expired; from the Authority Plane, also for the `resource` and from the issuer the Platform Plane publishes; any other is refused `unauthenticated` and never sent.
A token is held by its binding, the digest of the certificate shown and the thumbprint it is bound to, so a new certificate, SVID or proof key is a new token, and a new certificate a new connection.
A certificate past its `notAfter` gets no new token, refused `usage`.
While the Authority Plane cannot answer, a refusal of class `unavailable`, the token held serves until it ends; any other refusal, such as `invalid_client` for an identity suspended, drops it.

### A credential of your own

`Credential` is an interface: a package outside the SDK implements it for a credential of its own, such as a cloud's identity or an Authority Plane of another product, with no change to the SDK.
The client asks it three questions:

| Method                | Answers                                                                                                                    |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `certificate()`       | the `Credential.Certificate`, its chain and key, to show on every handshake, asked before each connection; `null` for none |
| `proofKey()`          | the `ProofKey` DPoP proofs are signed with: `ProofKey.of(privateKey, publicKey)`, or `ProofKey.generate()`                 |
| `token(TokenRequest)` | a `Token` for `request.resource()`, bound as `request.binding()` asks: `CERTIFICATE`, `cnf.x5t#S256`; `DPOP`, `cnf.jkt`    |

`request.endpoint()` is the Permguard Authority Plane's token endpoint, which the SDK gives: `exchangeCertificate()` presents `certificate()` (`tls_client_auth`), and `exchangeAssertion(jwt)` presents a JWT as a client assertion with a proof of `proofKey()`.
An extension that gets its JWT its own way reuses it, and one whose tokens come from elsewhere ignores it.
An example, written here only: a workload whose platform hands it a JWT of an `oidc` Identity Source over a local endpoint.

```java
import com.permguard.Credential;
import com.permguard.ProofKey;
import com.permguard.Token;
import com.permguard.TokenRequest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/** A JWT the platform hands this workload at a local endpoint, exchanged at the Authority Plane for a token bound to a key it makes once. */
public final class HandedJwt implements Credential {
    private final HttpClient http = HttpClient.newHttpClient();
    private final ProofKey key = ProofKey.generate();
    private final URI url;

    public HandedJwt(URI url) {
        this.url = url;
    }

    @Override
    public Certificate certificate() {
        return null; // no certificate: TLS listeners only
    }

    @Override
    public ProofKey proofKey() {
        return key;
    }

    @Override
    public Token token(TokenRequest request) {
        // A JWT is spent at the token endpoint: one asked of the platform for each token.
        try {
            String jwt = http.send(HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(5)).build(),
                    HttpResponse.BodyHandlers.ofString()).body().strip();
            return request.endpoint().exchangeAssertion(jwt);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(exception);
        }
    }
}
```

`Client.Options.builder().credential(new HandedJwt(URI.create("http://127.0.0.1:8080/jwt")))` takes it as it takes a built-in; with no certificate to show, it reaches TLS listeners only, as a built-in JWT does.
The client sends what `token` returns only when it is bound as asked: a `Token` of type `DPOP` whose `bound` is `proofKey().jkt()`, or of type `BEARER` whose `bound` is the certificate's `x5t#S256`.

The development configurations Permguard ships grant `decision.evaluate` to every caller on their plaintext listener, so the quick start needs no credential.
See the [Authority Plane](https://docs.permguard.com/how-it-works/authority-plane) for identities, Identity Sources and permissions.

## Identifiers, references and selectors

`PermguardId`, `PermguardIdPrefix`, `Reference`, `Resource` and `Selector` read and write Permguard's names in their one canonical form, and refuse any other spelling with the code `invalid_argument`, or `invalid_selector` for a selector.
A Permguard ID is `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`: the tenant, always the fourth segment, is `platform` or an Account ID of 16 digits, and the kind the fifth.
The refusal of an identifier, a prefix, a reference, a name or a SPIFFE ID also says why, `refusal.reason()`, by the token Permguard names it by, such as `no_tenant` for a text of the form before Permguard IDs.

```java
var reference = Reference.parse(
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery");
var selector = Selector.parse("plane/data/tenant/platform/profile/native/*");
boolean covered = selector.covers(Resource.parse(
        "plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010"));
```

The parts of an identifier are typed: its `Scope`, `{org}/{partition}/{region}`, its `Tenant`, its `Kind`, its `Name`, and below an identity pool its `ObjectKind` and its id.
A name is a UUID v7 or a chosen name, `[a-z0-9]`, then `[a-z0-9-]`, 1 to 63 characters, ending with a letter or a digit; a server generates a resource's name, so the SDK reads names and makes none.
A singleton, the Platform, Authority or Tenant Plane, has no name; every other kind always has one, `default` in the configurations Permguard ships.
The constructors check what the parser checks, and an identifier maps to its SPIFFE ID and back:

```java
var scope = new Scope("acme.com", "global", "eu-west-1");
var billing = PermguardId.poolObject(scope, Tenant.PLATFORM, Name.parse("default"), ObjectKind.WORKLOAD,
        Name.parse("billing"));
// permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing
var plane = PermguardId.instance(scope, Tenant.PLATFORM, Kind.CONTROL_PLANE, Name.parse("default"));
// spiffe://acme.com/global/eu-west-1/platform/control-plane/default
String spiffe = plane.toSpiffe();
```

A prefix and a reference are built from the same typed parts, never written by hand.
`PermguardIdPrefix.forScope`, `forTenant`, `forInstances`, `forPool` and `forPoolObjects` write a prefix's canonical text, and `forInstances` refuses a singleton, below which nothing lies, and a kind only `platform` has under an Account ID.
A prefix reads back as its parts: `region()`, `tenant()`, `kind()`, `pool()` and `objectKind()`, each `null` where the prefix stops before it.
`Reference.of` writes a reference from its Plane, its tenant and, as far as it reaches, its zone, ledger and ref, and refuses what `Reference.parse` refuses of the text it writes:

```java
var everyControlPlane = PermguardIdPrefix.forInstances(scope, Tenant.PLATFORM, Kind.CONTROL_PLANE);
// permguard://acme.com/global/eu-west-1/platform/control-plane/
boolean covers = everyControlPlane.covers(plane);
var ledger = Reference.of(plane, Tenant.PLATFORM, "delivery", "release-pipeline", "main");
// permguard://acme.com/global/eu-west-1/platform/control-plane/default/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main
```

An identity pool holds identities, workloads, applications and Identity Sources, and the object kinds of Permguard Enterprise, which the parser reads too.
Below the tenant, a Control or Data Plane's resource sits in the resource profile `profile/native`, the only one: another profile, none where a zone follows, or `profile/*` is refused, never read as `native`.
The SDK reads the shared vectors of Permguard's contracts, `identifiers.json`, `selectors.json` and `dpop.json`, in its tests: every identifier, prefix, reference, name and SPIFFE ID they accept or refuse, with its reason, every construction of an identifier and of a prefix, and every name a server generates, read as written.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `sdk/src/main/proto`, its shared vectors of identifiers, selectors and DPoP proofs, in `sdk/src/test/resources/vectors`, and its registry of stable codes, in `sdk/src/test/resources/contracts`.
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane over HTTP and gRPC, on TLS and mutual TLS, with a person's and a workload's certificate.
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

With `PERMGUARD_DATA_PLANE`, the data plane's identifier, it proves itself with the credential the environment names, and `PERMGUARD_TLS_CA_FILE` names the certificates the servers are trusted under.

Maven generates the protobuf and gRPC sources from the checked-in native v1 contract at every build.
`sdk/src/main/proto/permguard/data/v1/pdp.proto` is the canonical contract of the Permguard `PERMGUARD_CONTRACT` names, with the Java options added; `bash scripts/check-contract.sh` checks it and the shared vectors.
`scripts/e2e-server.sh` runs that Permguard twice, from `PERMGUARD_BIN`, its release or its source, with its `config.local-tls.yml` and its `config.local-mtls.yml`, each with a ledger and a workload, `…/platform/identity-pool/default/workload/sdk`, its certificate signed by the development CA, the end-to-end test asks; it sets them up with the CLI's `permguard authority identities` commands:

```bash
scripts/e2e-server.sh prepare /tmp/permguard
scripts/e2e-server.sh serve /tmp/permguard      # both servers, in another terminal
scripts/e2e-server.sh setup /tmp/permguard
set -a; . /tmp/permguard/e2e.env; set +a
mvn -f sdk/pom.xml test -Dtest=DataPlaneE2E
```

`E2E_PORT_OFFSET` moves its ports when another server holds them, the mutual-TLS server's 200 above.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Java and the Java logo are trademarks of Oracle and/or its affiliates, shown only to name the language this SDK is for.
