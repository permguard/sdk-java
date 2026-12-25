// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

/**
 * What an identity pool holds: the seventh segment of a Permguard ID, only after
 * {@code identity-pool/{pool}/}. Every object kind of the grammar is read, Enterprise's included;
 * Permguard Community serves {@link #servedByCommunity() four} of them.
 */
public enum ObjectKind {
    /** A person. */
    IDENTITY("identity"),
    /** Automation that no person runs: a script, a pipeline, an SDK unattended. */
    WORKLOAD("workload"),
    /** An application calling Planes through an SDK. */
    APPLICATION("application"),
    /** An Identity Source: what authenticates, never a caller. */
    IDENTITY_SOURCE("identity-source"),
    GROUP("group"),
    ROLE("role"),
    PERMISSION("permission"),
    SERVICE_CATALOG("service-catalog"),
    AI_GATEWAY("ai-gateway"),
    MODEL("model"),
    MCP_GATEWAY("mcp-gateway"),
    MCP_SERVER("mcp-server"),
    TOOL("tool");

    private final String text;

    ObjectKind(String text) {
        this.text = text;
    }

    /** The object kind {@code text} spells, or {@code null} when it spells none. */
    static ObjectKind of(String text) {
        for (ObjectKind kind : values()) {
            if (kind.text.equals(text)) return kind;
        }
        return null;
    }

    /** Whether Permguard Community serves objects of this kind: an identity, a workload, an application or an Identity Source. */
    public boolean servedByCommunity() {
        return this == IDENTITY || this == WORKLOAD || this == APPLICATION || this == IDENTITY_SOURCE;
    }

    /** Whether an object of this kind is a principal: a person or a workload. */
    public boolean principal() {
        return this == IDENTITY || this == WORKLOAD;
    }

    /** Its one spelling, such as {@code identity-source}. */
    @Override
    public String toString() { return text; }
}
