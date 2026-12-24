// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;

/**
 * The built-in token given: an access token obtained elsewhere, with the key it is bound to, never
 * renewed. A {@code DPoP} token comes with the key pair its {@code cnf.jkt} names and reaches TLS
 * listeners, with a proof of that key; a certificate-bound one comes with the certificate its
 * {@code cnf.x5t#S256} names and reaches the listeners that ask for it (mTLS). It is checked when it is
 * given: an access token ({@code typ} {@code at+jwt}) bound to that key, with an {@code exp} and an
 * {@code aud}, a string or an array of one; and before it is sent, in this order: for the {@code resource}
 * asked ({@code usage}), bound as the listener asks ({@code usage}), not expired ({@code unauthenticated}).
 * Nothing here prints the token.
 */
final class GivenToken implements Credential {
    private static final ObjectMapper JSON = new ObjectMapper();

    private final String token;
    private final Token.Type type;
    private final ProofKey proofKey;
    private final Certificate certificate;
    private final String audience;
    private final Instant expiresAt;
    private final String bound;

    private GivenToken(String token, Token.Type type, ProofKey proofKey, Certificate certificate) {
        Objects.requireNonNull(token, "token");
        String[] parts = token.split("\\.", -1);
        JsonNode header;
        JsonNode claims;
        try {
            if (parts.length != 3 || !token.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
                throw new IllegalArgumentException("not a JWT");
            }
            header = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]));
            claims = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
        } catch (IOException | IllegalArgumentException exception) {
            throw Refusal.usage("the token given is not an access token, a JWT of `typ` at+jwt");
        }
        if (header == null || claims == null || !"at+jwt".equals(header.path("typ").asText(""))) {
            throw Refusal.usage("the token given is not an access token, a JWT of `typ` at+jwt");
        }
        String member = type == Token.Type.DPOP ? "jkt" : "x5t#S256";
        String expected = type == Token.Type.DPOP ? proofKey.jkt() : certificate.x5t();
        JsonNode cnf = claims.get("cnf");
        if (cnf == null || cnf.size() != 1 || !expected.equals(cnf.path(member).asText(null))) {
            throw Refusal.usage("the token given is not bound to the key given with it: its `cnf` names no `"
                    + member + "` of " + (type == Token.Type.DPOP ? "that key" : "that certificate"));
        }
        JsonNode aud = claims.path("aud");
        String audience = aud.isTextual() ? aud.asText()
                : aud.isArray() && aud.size() == 1 && aud.get(0).isTextual() ? aud.get(0).asText() : null;
        if (audience == null || audience.isEmpty()) {
            throw Refusal.usage("the token given names no `aud`, the one Plane it is for: a string, or an array of one");
        }
        if (!claims.path("exp").canConvertToLong()) {
            throw Refusal.usage("the token given has no `exp`: a token given is never renewed, and ends when it expires");
        }
        this.token = token;
        this.type = type;
        this.proofKey = proofKey;
        this.certificate = certificate;
        this.audience = audience;
        this.expiresAt = Instant.ofEpochSecond(claims.path("exp").asLong());
        this.bound = expected;
    }

    static GivenToken dpop(String token, ProofKey key) {
        Objects.requireNonNull(key, "key");
        return new GivenToken(token, Token.Type.DPOP, key, null);
    }

    static GivenToken certificateBound(String token, Certificate certificate) {
        Objects.requireNonNull(certificate, "certificate");
        // A certificate names at most one Permguard ID: refused here, when the credential is made.
        certificate.clientId();
        return new GivenToken(token, Token.Type.BEARER,
                ProofKey.of(certificate.key(), certificate.leaf().getPublicKey()), certificate);
    }

    @Override
    public Certificate certificate() {
        return certificate;
    }

    @Override
    public ProofKey proofKey() {
        return proofKey;
    }

    @Override
    public Token token(TokenRequest request) {
        if (!audience.equals(request.resource())) {
            throw Refusal.usage("the token given is not for " + request.resource() + ": its `aud` names another destination");
        }
        if (type == Token.Type.BEARER && request.binding() == TokenRequest.Binding.DPOP) {
            throw Refusal.usage("the token given is bound to its certificate (cnf.x5t#S256) and is sent beside it to "
                    + "listeners with mutual TLS only: this listener asks for no client certificate");
        }
        if (!expiresAt.isAfter(Instant.now())) {
            throw Refusal.unauthenticated("the token given expired at " + expiresAt + ": a token given is never renewed");
        }
        return new Token(token, type, expiresAt, bound);
    }

    @Override
    public String toString() {
        return "Credential[a token given, " + type.scheme() + "]";
    }
}
