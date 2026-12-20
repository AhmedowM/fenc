# tests/test_cli_e2e.cmake
# End-to-end CLI verification: encrypt -> info -> verify -> decrypt -> compare.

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
set(_dec "${WORK_DIR}/output.txt")
set(_key "${WORK_DIR}/key.bin")

file(WRITE "${_plain}" "fenc end-to-end cli verification payload 0123456789abcdef\n")
# Exactly 32 ASCII bytes => 32-byte raw key file.
file(WRITE "${_key}" "0123456789abcdef0123456789abcdef")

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
endfunction()

_run_expect_zero("encrypt" encrypt "${_plain}" "${_enc}" --key-file "${_key}")
_run_expect_zero("info" info "${_enc}")
_run_expect_zero("verify" verify "${_enc}" --key-file "${_key}")
_run_expect_zero("decrypt" decrypt "${_enc}" "${_dec}" --key-file "${_key}")

file(READ "${_plain}" _orig_hex HEX)
file(READ "${_dec}" _rest_hex HEX)
if(NOT _orig_hex STREQUAL _rest_hex)
    message(FATAL_ERROR "test_cli_e2e: decrypted output does not match original")
endif()

# Verify no-overwrite returns non-zero.
execute_process(
    COMMAND "${FENC_EXE}" encrypt "${_plain}" "${_enc}" --key-file "${_key}"
    RESULT_VARIABLE _ow_rc
    OUTPUT_QUIET ERROR_QUIET
)
if(_ow_rc EQUAL 0)
    message(FATAL_ERROR "test_cli_e2e: expected encrypt onto existing file to fail")
endif()

file(REMOVE_RECURSE "${WORK_DIR}")
message(STATUS "test_cli_e2e: OK")
