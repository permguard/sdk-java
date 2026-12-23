// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * The built-in JWT credential: a JWT of an {@code oidc} Identity Source, read from a file or asked of a
 * provider for each token, a file also once when it is made, and presented at the token endpoint as an
 * RFC 7523 client assertion with a DPoP proof ({@code private_key_jwt}). Its tokens are bound to a key it makes once, in memory: it has
 * no certificate, so it reaches TLS listeners only. A JWT is spent at the token endpoint, so each token
 * takes a new one. Nothing here prints a JWT.
 */
final class JwtAssertion implements Credential {
    private final Supplier<String> jwt;
    private final String described;
    private final ProofKey proofKey = ProofKey.generate();

    private JwtAssertion(Supplier<String> jwt, String described) {
        this.jwt = jwt;
        this.described = described;
    }

    /**
     * The JWT the file at {@code path} holds, when only its owner reads it: read now, so a missing file, one
     * others may read or one that holds no JWT is refused {@code usage} here, and again for each token.
     */
    static JwtAssertion file(Path path) {
        Objects.requireNonNull(path, "path");
        Supplier<String> read = () -> new String(Secrets.read(path, "the JWT file"), StandardCharsets.US_ASCII).strip();
        if (!compact(read.get())) {
            throw Refusal.usage("the JWT file " + path + " holds no JWT: one compact JWS, three base64url parts");
        }
        return new JwtAssertion(read, "JWT file " + path);
    }

    /** Whether {@code jwt} reads as one compact JWS: one printable word of three parts. */
    static boolean compact(String jwt) {
        return jwt != null && jwt.split("\\.", -1).length == 3 && jwt.chars().allMatch(c -> c > 0x20 && c < 0x7f);
    }

    /** The JWT {@code provider} returns, asked for each token. */
    static JwtAssertion provider(Supplier<String> provider) {
        Objects.requireNonNull(provider, "provider");
        return new JwtAssertion(() -> {
            String given = provider.get();
            if (given == null) throw Refusal.usage("the JWT provider returned no JWT");
            return given.strip();
        }, "JWT provider");
    }

    @Override
    public Certificate certificate() {
        return null;
    }

    @Override
    public ProofKey proofKey() {
        return proofKey;
    }

    @Override
    public Token token(TokenRequest request) {
        return request.endpoint().exchangeAssertion(jwt.get());
    }

    @Override
    public String toString() {
        return "Credential[" + described + "]";
    }
}
