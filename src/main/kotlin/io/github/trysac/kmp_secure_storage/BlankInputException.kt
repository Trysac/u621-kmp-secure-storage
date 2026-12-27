package io.github.trysac.kmp_secure_storage

/** Base class of every error of this library; [code] is stable and machine readable. */
public open class StorageException(
    /** Stable machine-readable error code. */
    public val code: String,
    message: String,
    cause: Throwable? = null,
) : IllegalArgumentException(message, cause)

/** A stored record failed authentication or is malformed: it was changed, moved or corrupted. */
public open class TamperedException(
    message: String = "stored record failed authentication",
    code: String = "tampered",
    cause: Throwable? = null,
) : StorageException(code, message, cause)

/** A record starts with a format byte this version does not know. */
public class UnsupportedFormatException : TamperedException("unsupported record format", "unsupported_format")

/** The key needed to read or write a record is not available; the library never returns an empty value instead. */
public class KeyUnavailableException(
    message: String = "no usable key is available",
    cause: Throwable? = null,
) : StorageException("key_unavailable", message, cause)

/** A size or entry-count limit was exceeded. */
public class LimitExceededException(
    message: String,
) : StorageException("limit_exceeded", message)
