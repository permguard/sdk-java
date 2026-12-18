// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Files that hold a private key or a secret key, read only when nobody but their owner reads them,
 * on every platform (SEC-015), as the Permguard CLI reads its secret key file, in its words: on
 * POSIX, the reader's own file, named, not linked to, with no permission for its group or others,
 * or a file root owns that its group may only read, as an orchestrator mounts a secret for a
 * process that is not root; on Windows, a file named, not linked to, whose access list lets only
 * its owner, SYSTEM and the Administrators read it.
 */
final class Secrets {
    private static final long MAX_BYTES = 64 * 1024;
    private static final Set<PosixFilePermission> OTHERS = EnumSet.of(
            PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE);
    private static final Set<PosixFilePermission> GROUP_BEYOND_READ =
            EnumSet.of(PosixFilePermission.GROUP_WRITE, PosixFilePermission.GROUP_EXECUTE);
    private static final List<String> WINDOWS_TRUSTED =
            List.of("NT AUTHORITY\\SYSTEM", "BUILTIN\\Administrators");

    private Secrets() {}

    /** The bytes of {@code path}, {@code what} naming it in a refusal. */
    static byte[] read(Path path, String what) {
        try {
            boolean linked = Files.isSymbolicLink(path);
            Path file = path.toRealPath();
            var attributes = Files.readAttributes(file, BasicFileAttributes.class);
            if (!attributes.isRegularFile()) throw Refusal.usage(what + " " + path + " is not a regular file");
            if (attributes.size() > MAX_BYTES) throw Refusal.usage(what + " " + path + " is larger than 64 KiB");
            String why = refusal(file, linked);
            if (why != null) throw Refusal.usage(what + " " + path + ": " + why);
            return Files.readAllBytes(file);
        } catch (IOException exception) {
            throw Refusal.usage(what + " " + path + " cannot be read: " + exception.getMessage());
        }
    }

    /**
     * Why {@code file} is refused, {@code null} when only its owner reads it; {@code linked} says
     * whether the path named a link to it.
     */
    static String refusal(Path file, boolean linked) throws IOException {
        var posix = Files.getFileAttributeView(file, java.nio.file.attribute.PosixFileAttributeView.class);
        if (posix != null) {
            PosixFileAttributes attributes = posix.readAttributes();
            var permissions = attributes.permissions();
            String owner = attributes.owner().getName();
            if (owner.equals(System.getProperty("user.name"))) {
                if (linked) return "is a link: name the file itself";
                if (permissions.stream().anyMatch(OTHERS::contains)
                        || permissions.contains(PosixFilePermission.GROUP_READ)
                        || permissions.stream().anyMatch(GROUP_BEYOND_READ::contains)) {
                    return "may be read by others than its owner: chmod 600 it";
                }
                return null;
            }
            if (owner.equals("root")) {
                if (permissions.stream().anyMatch(OTHERS::contains)
                        || permissions.stream().anyMatch(GROUP_BEYOND_READ::contains)) {
                    return "is root's and may be written by its group or read by others: chmod 440 it";
                }
                return null;
            }
            return "belongs to another user";
        }
        if (linked) return "is a link: name the file itself";
        var acl = Files.getFileAttributeView(file, AclFileAttributeView.class);
        if (acl == null) return "has no permissions this platform lets the SDK check";
        String owner = acl.getOwner().getName();
        for (var entry : acl.getAcl()) {
            String principal = entry.principal().getName();
            if (entry.type() == AclEntryType.ALLOW
                    && entry.permissions().contains(AclEntryPermission.READ_DATA)
                    && !principal.equals(owner)
                    && WINDOWS_TRUSTED.stream().noneMatch(principal::equalsIgnoreCase)) {
                return "may be read by " + principal + ": let its owner alone read it";
            }
        }
        return null;
    }
}
