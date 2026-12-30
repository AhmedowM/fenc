# tests/test_cli_e2e.cmake
# End-to-end CLI verification covering happy paths, tamper detection, and error handling.

if(NOT DEFINED FENC_EXE OR NOT EXISTS "${FENC_EXE}")
    message(FATAL_ERROR "test_cli_e2e: FENC_EXE not found: '${FENC_EXE}'")
endif()
if(NOT DEFINED WORK_DIR)
    message(FATAL_ERROR "test_cli_e2e: WORK_DIR not defined")
endif()

file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}")

set(_plain "${WORK_DIR}/input.txt")
set(_enc "${WORK_DIR}/input.fenc")
set(_tampered "${WORK_DIR}/tampered.fenc")
set(_dec "${WORK_DIR}/output.txt")
set(_bad_dec "${WORK_DIR}/bad_output.txt")
set(_garbage "${WORK_DIR}/garbage.bin")
set(_key "${WORK_DIR}/key.bin")
set(_wrong_key "${WORK_DIR}/wrong_key.bin")
set(_short_key "${WORK_DIR}/short_key.bin")

file(WRITE "${_plain}" "fenc end-to-end cli verification payload 0123456789abcdef\n")
file(WRITE "${_garbage}" "not a valid fenc container")
# Exactly 32 ASCII bytes => 32-byte raw key files.
file(WRITE "${_key}" "0123456789abcdef0123456789abcdef")
file(WRITE "${_wrong_key}" "fedcba9876543210fedcba9876543210")
file(WRITE "${_short_key}" "too-short")

function(_run_expect_zero label)
    execute_process(
        COMMAND "${FENC_EXE}" ${ARGN}
        RESULT_VARIABLE _rc
        OUTPUT_VARIABLE _out
        ERROR_VARIABLE _err
    )
    if(NOT _rc EQUAL 0)
        message(FATAL_ERROR "test_cli_e2e [${label}] failed (rc=${_rc})\nstdout: ${_out}\nstderr: ${_err}")
    endif()
    set(LAST_STDOUT "${_out}" PARENT_SCOPE)
endfunction()

function(_run_expect_nonzero label)
    execute_process(
        COMMAND "${FENC_EXE}" ${ARGN}
        RESULT_VARIABLE _rc
        OUTPUT_VARIABLE _out
        ERROR_VARIABLE _err
    )
    if(_rc EQUAL 0)
        message(FATAL_ERROR "test_cli_e2e [${label}] unexpectedly succeeded\nstdout: ${_out}\nstderr: ${_err}")
    endif()
endfunction()

# Flags & usage checks
_run_expect_zero("short-version" -V)
_run_expect_zero("short-help" -h)
_run_expect_nonzero("no-args")
_run_expect_nonzero("info-missing-arg" info)
_run_expect_nonzero("encrypt-missing-arg" encrypt "${_plain}")
_run_expect_nonzero("verify-missing-arg" verify)

# Happy path: encrypt -> info -> verify -> decrypt -> compare
_run_expect_zero("encrypt" encrypt "${_plain}" "${_enc}" --key-file "${_key}")
_run_expect_zero("info" info "${_enc}")
if(NOT LAST_STDOUT MATCHES "version:[ ]+1")
    message(FATAL_ERROR "test_cli_e2e [info]: missing 'version: 1' in output:\n${LAST_STDOUT}")
endif()
if(NOT LAST_STDOUT MATCHES "key_mode:[ ]+2")
    message(FATAL_ERROR "test_cli_e2e [info]: missing 'key_mode: 2' in output:\n${LAST_STDOUT}")
endif()

_run_expect_zero("verify" verify "${_enc}" --key-file "${_key}")
if(NOT LAST_STDOUT MATCHES "verify: ok")
    message(FATAL_ERROR "test_cli_e2e [verify]: missing 'verify: ok' in output:\n${LAST_STDOUT}")
endif()
_run_expect_zero("info-json" info "${_enc}" --json)
if(NOT LAST_STDOUT MATCHES "\"format\":\"FENC\"")
    message(FATAL_ERROR "test_cli_e2e [info-json]: missing format FENC in:\n${LAST_STDOUT}")
endif()
_run_expect_zero("verify-json" verify "${_enc}" --key-file "${_key}" --json)
if(NOT LAST_STDOUT MATCHES "\"verified\":true")
    message(FATAL_ERROR "test_cli_e2e [verify-json]: missing verified:true in:\n${LAST_STDOUT}")
endif()

_run_expect_zero("decrypt" decrypt "${_enc}" "${_dec}" --key-file "${_key}")

file(READ "${_plain}" _orig_hex HEX)
file(READ "${_dec}" _rest_hex HEX)
if(NOT _orig_hex STREQUAL _rest_hex)
    message(FATAL_ERROR "test_cli_e2e: decrypted output does not match original")
endif()

# No-overwrite check
_run_expect_nonzero("encrypt-no-overwrite" encrypt "${_plain}" "${_enc}" --key-file "${_key}")
_run_expect_nonzero("decrypt-no-overwrite" decrypt "${_enc}" "${_dec}" --key-file "${_key}")

# Wrong key-file must fail and must NOT leave destination file behind
_run_expect_nonzero("verify-wrong-key" verify "${_enc}" --key-file "${_wrong_key}")
_run_expect_nonzero("decrypt-wrong-key" decrypt "${_enc}" "${_bad_dec}" --key-file "${_wrong_key}")
if(EXISTS "${_bad_dec}")
    message(FATAL_ERROR "test_cli_e2e: failed decrypt left output file behind: ${_bad_dec}")
endif()

# Invalid key-file size & missing input
_run_expect_nonzero("encrypt-short-key" encrypt "${_plain}" "${_bad_dec}" --key-file "${_short_key}")
_run_expect_nonzero("decrypt-missing-src" decrypt "${WORK_DIR}/nope.fenc" "${_bad_dec}" --key-file "${_key}")
_run_expect_nonzero("verify-invalid-max-mem" verify "${_enc}" --key-file "${_key}" --max-mem-kib abc)
_run_expect_nonzero("encrypt-invalid-chunk-size" encrypt "${_plain}" "${_bad_dec}" --key-file "${_key}" --chunk-size 1)
_run_expect_nonzero("encrypt-bad-kdf-flag" encrypt "${_plain}" "${_bad_dec}" --key-file "${_key}" --kdf-mem-kib nope)
_run_expect_nonzero("encrypt-mfa-missing-keyfile" encrypt "${_plain}" "${_bad_dec}" --mfa)
_run_expect_nonzero("decrypt-mfa-missing-keyfile" decrypt "${_enc}" "${_bad_dec}" --mfa)

# Custom --chunk-size round-trip check
set(_enc_chunk "${WORK_DIR}/input_chunk.fenc")
set(_dec_chunk "${WORK_DIR}/output_chunk.txt")
_run_expect_zero("encrypt-chunk-size" encrypt "${_plain}" "${_enc_chunk}" --key-file "${_key}" --chunk-size 65536)
_run_expect_zero("info-chunk-size" info "${_enc_chunk}")
if(NOT LAST_STDOUT MATCHES "chunk_size:[ ]+65536")
    message(FATAL_ERROR "test_cli_e2e [info-chunk-size]: expected chunk_size: 65536 in:\n${LAST_STDOUT}")
endif()
_run_expect_zero("decrypt-chunk-size" decrypt "${_enc_chunk}" "${_dec_chunk}" --key-file "${_key}")

# --aead aes256gcm (when OpenSSL is compiled into CLI)
set(_enc_aes "${WORK_DIR}/input_aes.fenc")
set(_dec_aes "${WORK_DIR}/output_aes.txt")
execute_process(
    COMMAND "${FENC_EXE}" encrypt "${_plain}" "${_enc_aes}" --key-file "${_key}" --aead aes256gcm
    RESULT_VARIABLE _aes_rc
    OUTPUT_VARIABLE _aes_out
    ERROR_VARIABLE _aes_err
)
if(_aes_rc EQUAL 0)
    _run_expect_zero("info-aes" info "${_enc_aes}")
    if(NOT LAST_STDOUT MATCHES "aes256gcm")
        message(FATAL_ERROR "test_cli_e2e [info-aes]: expected aes256gcm in:\n${LAST_STDOUT}")
    endif()
    _run_expect_zero("decrypt-aes" decrypt "${_enc_aes}" "${_dec_aes}" --key-file "${_key}")
    file(READ "${_dec_aes}" _aes_hex HEX)
    if(NOT _orig_hex STREQUAL _aes_hex)
        message(FATAL_ERROR "test_cli_e2e [decrypt-aes]: mismatch")
    endif()
endif()

# --compress zstd (when zstd is compiled into CLI)
set(_enc_zstd "${WORK_DIR}/input_zstd.fenc")
set(_dec_zstd "${WORK_DIR}/output_zstd.txt")
execute_process(
    COMMAND "${FENC_EXE}" encrypt "${_plain}" "${_enc_zstd}" --key-file "${_key}" --compress zstd
    RESULT_VARIABLE _z_rc
    OUTPUT_VARIABLE _z_out
    ERROR_VARIABLE _z_err
)
if(_z_rc EQUAL 0)
    _run_expect_zero("info-zstd" info "${_enc_zstd}")
    if(NOT LAST_STDOUT MATCHES "zstd")
        message(FATAL_ERROR "test_cli_e2e [info-zstd]: expected zstd in:\n${LAST_STDOUT}")
    endif()
    _run_expect_zero("decrypt-zstd" decrypt "${_enc_zstd}" "${_dec_zstd}" --key-file "${_key}")
    file(READ "${_dec_zstd}" _z_hex HEX)
    if(NOT _orig_hex STREQUAL _z_hex)
        message(FATAL_ERROR "test_cli_e2e [decrypt-zstd]: mismatch")
    endif()
endif()

# keygen / sign / verify-sig (X-Wing always, ML-DSA-44 when OpenSSL is built)
_run_expect_zero("keygen-xwing" keygen xwing "${WORK_DIR}/xw.pk" "${WORK_DIR}/xw.sk")
execute_process(
    COMMAND "${FENC_EXE}" keygen mldsa44 "${WORK_DIR}/ds.pk" "${WORK_DIR}/ds.sk"
    RESULT_VARIABLE _kg_rc
    OUTPUT_VARIABLE _kg_out
    ERROR_VARIABLE _kg_err
)
if(_kg_rc EQUAL 0)
    if(UNIX)
        execute_process(
            COMMAND stat -c %a "${WORK_DIR}/ds.sk"
            OUTPUT_VARIABLE _sk_mode
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(_sk_mode AND NOT _sk_mode STREQUAL "600")
            message(FATAL_ERROR "test_cli_e2e [keygen-perms]: expected mode 600 on ds.sk, got '${_sk_mode}'")
        endif()
    endif()
    _run_expect_zero("sign-mldsa44" sign mldsa44 "${WORK_DIR}/ds.sk" "${_plain}" "${WORK_DIR}/in.sig")
    _run_expect_zero("verify-sig-mldsa44" verify-sig mldsa44 "${WORK_DIR}/ds.pk" "${_plain}" "${WORK_DIR}/in.sig")
    _run_expect_nonzero("verify-sig-tampered" verify-sig mldsa44 "${WORK_DIR}/ds.pk" "${_garbage}" "${WORK_DIR}/in.sig")
endif()

# envelope encrypt / decrypt (always present; succeeds when FENC_BUILD_ENVELOPE=ON)
set(_env_file "${WORK_DIR}/msg.fenv")
set(_env_out "${WORK_DIR}/msg_env.txt")
execute_process(
    COMMAND "${FENC_EXE}" envelope encrypt "${_plain}" "${_env_file}" --recipient "${WORK_DIR}/xw.pk" --aead aes256gcm
    RESULT_VARIABLE _ev_rc
)
if(_ev_rc EQUAL 0)
    _run_expect_zero("envelope-decrypt" envelope decrypt "${_env_file}" "${_env_out}" --key-file "${WORK_DIR}/xw.sk")
    file(READ "${_env_out}" _env_hex HEX)
    if(NOT _orig_hex STREQUAL _env_hex)
        message(FATAL_ERROR "test_cli_e2e [envelope-decrypt]: mismatch")
    endif()
endif()

# archive pack / unpack (always present; succeeds when FENC_BUILD_ARCHIVE=ON)
set(_arc_src "${WORK_DIR}/arc_src")
set(_arc_dst "${WORK_DIR}/arc_dst")
set(_arc_file "${WORK_DIR}/dir.farc")
file(MAKE_DIRECTORY "${_arc_src}/sub")
file(WRITE "${_arc_src}/sub/hello.txt" "hello archive")
execute_process(
    COMMAND "${FENC_EXE}" archive pack "${_arc_src}" "${_arc_file}"
    RESULT_VARIABLE _ar_rc
)
if(_ar_rc EQUAL 0)
    _run_expect_zero("archive-unpack" archive unpack "${_arc_file}" "${_arc_dst}")
    if(NOT EXISTS "${_arc_dst}/sub/hello.txt")
        message(FATAL_ERROR "test_cli_e2e [archive-unpack]: missing extracted file")
    endif()
endif()

# ecc encode / reconstruct (always present; succeeds when FENC_BUILD_ECC=ON)
set(_ecc_prefix "${WORK_DIR}/shard")
set(_ecc_out "${WORK_DIR}/ecc_rebuilt.bin")
execute_process(
    COMMAND "${FENC_EXE}" ecc encode 2 1 "${_plain}" "${_ecc_prefix}" --workers 2
    RESULT_VARIABLE _ec_rc
)
if(_ec_rc EQUAL 0)
    file(REMOVE "${_ecc_prefix}.0")
    _run_expect_zero("ecc-reconstruct" ecc reconstruct 2 1 "${_ecc_out}" "${_ecc_prefix}" --workers 2)
    if(NOT EXISTS "${_ecc_out}")
        message(FATAL_ERROR "test_cli_e2e [ecc-reconstruct]: missing rebuilt output")
    endif()
endif()

# --pipelined encrypt / decrypt round-trip
set(_enc_pipe "${WORK_DIR}/input_pipe.fenc")
set(_dec_pipe "${WORK_DIR}/output_pipe.txt")
_run_expect_zero("encrypt-pipelined" encrypt "${_plain}" "${_enc_pipe}" --key-file "${_key}" --pipelined)
_run_expect_zero("decrypt-pipelined" decrypt "${_enc_pipe}" "${_dec_pipe}" --key-file "${_key}" --pipelined)
file(READ "${_dec_pipe}" _pipe_hex HEX)
if(NOT _orig_hex STREQUAL _pipe_hex)
    message(FATAL_ERROR "test_cli_e2e [decrypt-pipelined]: mismatch")
endif()

# armor encode / decode round-trip (always available in core)
set(_arm_file "${WORK_DIR}/plain.asc")
set(_arm_out "${WORK_DIR}/plain_unarmored.txt")
_run_expect_zero("armor-encode" armor encode "FENC DATA" "${_plain}" "${_arm_file}")
_run_expect_zero("armor-decode" armor decode "FENC DATA" "${_arm_file}" "${_arm_out}")
_run_expect_nonzero("armor-wrong-label" armor decode "WRONG" "${_arm_file}" "${_bad_dec}")
file(READ "${_arm_out}" _arm_hex HEX)
if(NOT _orig_hex STREQUAL _arm_hex)
    message(FATAL_ERROR "test_cli_e2e [armor-decode]: mismatch")
endif()

# seekable encrypt / info / decrypt (when FENC_BUILD_SEEKABLE=ON)
set(_sk_file "${WORK_DIR}/input.fsk2")
set(_sk_out "${WORK_DIR}/output_sk.txt")
execute_process(
    COMMAND "${FENC_EXE}" seekable encrypt "${_plain}" "${_sk_file}" --key-file "${_key}" --chunk-size 65536 --threads 2
    RESULT_VARIABLE _sk_rc
)
if(_sk_rc EQUAL 0)
    _run_expect_zero("seekable-info" seekable info "${_sk_file}")
    if(NOT LAST_STDOUT MATCHES "FSK2")
        message(FATAL_ERROR "test_cli_e2e [seekable-info]: missing FSK2 in:\n${LAST_STDOUT}")
    endif()
    _run_expect_zero("seekable-info-json" seekable info "${_sk_file}" --json)
    if(NOT LAST_STDOUT MATCHES "\"format\":\"FSK2\"")
        message(FATAL_ERROR "test_cli_e2e [seekable-info-json]: missing format FSK2 in:\n${LAST_STDOUT}")
    endif()
    set(_sk_chunk0 "${WORK_DIR}/output_sk_c0.txt")
    _run_expect_zero("seekable-decrypt-chunk" seekable decrypt-chunk "${_sk_file}" "${_sk_chunk0}" --key-file "${_key}" --chunk 0)
    file(READ "${_sk_chunk0}" _sk_c0_hex HEX)
    if(NOT _orig_hex STREQUAL _sk_c0_hex)
        message(FATAL_ERROR "test_cli_e2e [seekable-decrypt-chunk]: mismatch")
    endif()
    _run_expect_zero("seekable-decrypt" seekable decrypt "${_sk_file}" "${_sk_out}" --key-file "${_key}" --threads 2)
    file(READ "${_sk_out}" _sk_hex HEX)
    if(NOT _orig_hex STREQUAL _sk_hex)
        message(FATAL_ERROR "test_cli_e2e [seekable-decrypt]: mismatch")
    endif()
endif()

# keygen mlkem768 & sign/verify-sig --embedded (when OpenSSL is enabled)
execute_process(
    COMMAND "${FENC_EXE}" keygen mlkem768 "${WORK_DIR}/mk.pk" "${WORK_DIR}/mk.sk"
    RESULT_VARIABLE _mk_rc
)
if(_mk_rc EQUAL 0)
    if(NOT EXISTS "${WORK_DIR}/mk.pk" OR NOT EXISTS "${WORK_DIR}/mk.sk")
        message(FATAL_ERROR "test_cli_e2e [keygen-mlkem768]: missing key files")
    endif()
endif()
if(_kg_rc EQUAL 0)
    _run_expect_zero("sign-embedded" sign mldsa44 "${WORK_DIR}/ds.sk" "${_plain}" "${WORK_DIR}/in.fsge" --embedded)
    _run_expect_zero("verify-embedded" verify-sig mldsa44 "${WORK_DIR}/ds.pk" "${WORK_DIR}/in.fsge" --embedded)
endif()

# Malformed file info & verify
_run_expect_nonzero("info-garbage" info "${_garbage}")
_run_expect_nonzero("verify-garbage" verify "${_garbage}" --key-file "${_key}")

# Trailing byte tamper check
execute_process(
    COMMAND "${CMAKE_COMMAND}" -E copy "${_enc}" "${_tampered}"
    RESULT_VARIABLE _cp_rc
)
if(NOT _cp_rc EQUAL 0)
    message(FATAL_ERROR "test_cli_e2e: copy failed")
endif()
# Append 1 trailing byte => must be rejected as trailing bytes/format error.
file(APPEND "${_tampered}" "X")
_run_expect_nonzero("verify-trailing-byte" verify "${_tampered}" --key-file "${_key}")
_run_expect_nonzero("decrypt-trailing-byte" decrypt "${_tampered}" "${_bad_dec}" --key-file "${_key}")
if(EXISTS "${_bad_dec}")
    message(FATAL_ERROR "test_cli_e2e: trailing-byte decrypt left output file behind")
endif()

file(REMOVE_RECURSE "${WORK_DIR}")
message(STATUS "test_cli_e2e: OK")
