# Copyright (c) The btclib developers
# Distributed under the MIT software license, see the accompanying
# LICENSE file or https://opensource.org/license/mit for the full text.

"""Tests for the `btclib_wallet.bip322` module.

The BIP's own vectors and the BIP322 vectors of btcd, from which the
BIP's generated vectors come, are vendored whole under `tests/_data/`;
`tests/_data/README.md` pins each revision.
They cover the transaction hashes, signature variants and refusals,
including the distinction between invalid and inconclusive signatures.
"""

from __future__ import annotations

import base64
import dataclasses
import string
from copy import deepcopy
from functools import partial
from typing import Any

import pytest
from base58_bech32.base58 import b58decode_check, b58encode_check
from bip32_descriptors.bip32 import rootxprv_from_seed
from btclib import b58, bms
from btclib.alias import ScriptList, TaprootScriptTree
from btclib.b32 import p2tr, p2wpkh, p2wsh
from btclib.b58 import p2pkh, p2wpkh_p2sh, wif_from_prv_key
from btclib.block.limits import MAX_BLOCK_SIGOPS_COST, MAX_BLOCK_WEIGHT
from btclib.exceptions import (
    BTClibRuntimeError,
    BTClibTypeError,
    BTClibValueError,
    InvalidPrvKeyError,
    NotAPrvKeyError,
    ScriptError,
)
from btclib.hashes import hash160, magic_message
from btclib.script import ScriptPubKey, address, serialize
from btclib.script.engine import ALL_FLAGS, ScriptFlag, sig_op_cost
from btclib.script.sig_hash import (
    ALL,
    ANYONECANPAY,
    DEFAULT,
    NONE,
    SINGLE,
    from_tx,
    legacy,
    segwit_v0,
)
from btclib.script.sig_hash import taproot as taproot_sig_hash
from btclib.script.taproot import input_script_sig, output_prvkey, output_pubkey
from btclib.script.taproot import serialize as serialize_tapscript
from btclib.script.witness import Witness
from btclib.tx import OutPoint, Tx, TxIn, TxOut
from ecc import dsa, ssa
from ecc.curves import secp256k1
from ecc.exceptions import EccRuntimeError
from ecc.hashes import reduce_to_hlen

from btclib_wallet import bip322
from btclib_wallet.exceptions import InconclusiveError
from btclib_wallet.psbt import Psbt, extract_tx, finalize
from tests import (
    EXCESS_PADDING,
    NOT_STRIPPED,
    load,
    no_bindings,
    padding_bits_set,
    vector_id,
)
from tests.secret_free import assert_secret_free

BASIC = load("_data", "basic-test-vectors.json", encoding="utf-8")
GENERATED = load("_data", "generated-test-vectors.json", encoding="utf-8")
BTCD = {
    name: load("_data", "btcd", name, encoding="utf-8")
    for name in (
        "basic-test-vectors.json",
        "generated-test-vectors.json",
        "generated-negative-test-vectors.json",
    )
}


def _btcd_params() -> list[Any]:
    """Return every pinned btcd vector with its expected validation state."""
    return [
        pytest.param(
            group,
            case,
            id=vector_id(i, name, group, case.get("description", case.get("type"))),
        )
        for name, groups in BTCD.items()
        for group, cases in groups.items()
        for i, case in enumerate(cases)
    ]


@pytest.mark.parametrize("group, case", _btcd_params())
def test_btcd_vector(group: str, case: dict[str, Any]) -> None:
    """Compare all three BIP322 outcomes with btcd's reference corpus.

    The files are from btcsuite/btcd PR 2521; tests/_data/README.md pins
    their bytes and revision. A malformed signature remains invalid,
    while a well-formed proof using an upgradeable rule is inconclusive.
    """
    msg, addr = case["message"].encode(), case["address"]
    if group == "tx_hashes":
        spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
        assert bip322.message_hash(msg).hex() == case["message_hash"]
        assert spend.id.hex() == case["to_spend_tx_hash"]
        assert bip322.to_sign(spend).id.hex() == case["to_sign_tx_hash"]
        return

    signatures = case.get("bip322_signatures", [case.get("signature")])
    for signature in signatures:
        try:
            bip322.assert_as_valid(msg, addr, signature)
        except InconclusiveError:
            result = "inconclusive"
        except (ValueError, BTClibRuntimeError, EccRuntimeError):
            result = "invalid"
        else:
            result = "valid"
        assert result == case.get("expected_result", "valid")


# the two private keys of the round-trip tests below, and the second is
# there to be the wrong one: a signature that verifies for the key that
# made it says nothing until one that did not is refused
WIF = "L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k"
OTHER_WIF = "L4DksdGZ4KQJfcLHD5Dv25fu8Rxyv7hHi2RjZR4TYzr8c6h9VNrp"

# the public key of the first, which is what an address builder takes:
# none of the four reads a WIF (issue btclib-org/btclib#1188)
WIF_PUB = b58.prv_key_data_from_wif(WIF).pub

# native segwit: the script types whose signature the simple variant may
# carry, the rest of `to_sign` being fixed for them
_NATIVE_SEGWIT = frozenset({"p2wpkh", "p2wsh", "p2tr"})

# the `error_substr` an error vector carries where the reference had a
# signature and the check on it failed; every other value of that field
# names the reading of the signature instead
_CHECKED_AND_FAILED = "invalid signature"


def _address(wif: str, script_type: str) -> str:
    """Return the address of one of the four types a single key owns.

    The public key and not the WIF: no address builder reads one
    (issue btclib-org/btclib#1188), and the parsed key works for all four alike.
    """
    pub_key = b58.prv_key_data_from_wif(wif, compressed=True).pub
    if script_type == "p2tr":
        return p2tr(output_pubkey(pub_key)[0])
    return {"p2pkh": p2pkh, "p2wpkh": p2wpkh, "p2sh-p2wpkh": p2wpkh_p2sh}[script_type](
        pub_key
    )


def _cases(group: str) -> list[dict[str, Any]]:
    """Return the vectors of one group, both files' merged."""
    cases: list[dict[str, Any]] = BASIC.get(group, []) + GENERATED.get(group, [])
    return cases


def _ids(group: str) -> list[str]:
    return [
        vector_id(i, case.get("type"), case.get("description"))
        for i, case in enumerate(_cases(group))
    ]


def test_required_and_upgradeable_rules_are_every_flag_named() -> None:
    """The two flag sets, against the OR of what each lists by name.

    Each is built as one long `|` chain whose operands have disjoint
    bits: `ScriptFlag` members, and first in REQUIRED_RULES `ALL_FLAGS`,
    a set of them rather than one. An `&` typed for one `|` binds
    tighter and joins only its two neighbours; their bits are disjoint,
    so both drop out. Nothing before this test called either name to
    notice a REQUIRED_RULES that dropped flags it names.
    """
    required = ALL_FLAGS
    for flag in (
        ScriptFlag.STRICTENC,
        ScriptFlag.LOW_S,
        ScriptFlag.NULLFAIL,
        ScriptFlag.MINIMALDATA,
        ScriptFlag.CLEANSTACK,
        ScriptFlag.MINIMALIF,
        ScriptFlag.MINIMALIF_ALL,
        ScriptFlag.CONST_SCRIPTCODE,
    ):
        required |= flag
    assert required == bip322.REQUIRED_RULES

    upgradeable = (
        ScriptFlag.DISCOURAGE_UPGRADABLE_NOPS
        | ScriptFlag.DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM
        | ScriptFlag.DISCOURAGE_UPGRADABLE_PUBKEYTYPE
        | ScriptFlag.DISCOURAGE_OP_SUCCESS
        | ScriptFlag.DISCOURAGE_UPGRADABLE_TAPROOT_VERSION
    )
    assert upgradeable == bip322.UPGRADEABLE_RULES
    # the two sets do not overlap: a required rule failing is invalid, an
    # upgradeable one inconclusive, and a flag in both could not be either
    assert not bip322.REQUIRED_RULES & bip322.UPGRADEABLE_RULES


@pytest.mark.parametrize("case", BASIC["tx_hashes"], ids=_ids("tx_hashes"))
def test_tx_hashes(case: dict[str, str]) -> None:
    """The two virtual transactions are the txids the BIP states.

    Where these agree, everything downstream is anchored: the message
    hash is the tag and the message, `to_spend` is that hash and the
    challenge script, and `to_sign` is `to_spend`'s txid. The third of
    the three messages is non-ASCII down to an astral-plane emoji, which
    is the case a length prefix or a terminator would break.
    """
    msg = case["message"].encode()
    script_pub_key = ScriptPubKey.from_address(case["address"]).script
    spend = bip322.to_spend(msg, script_pub_key)

    assert bip322.message_hash(msg).hex() == case["message_hash"]
    assert spend.id.hex() == case["to_spend_tx_hash"]
    assert bip322.to_sign(spend).id.hex() == case["to_sign_tx_hash"]


@pytest.mark.parametrize("case", _cases("simple"), ids=_ids("simple"))
def test_simple_vector(case: dict[str, Any]) -> None:
    """A witness stack verifies for the address it was made for.

    One of the four carries no prefix at all, which is the compatibility
    case: a verifier reads a prefixless signature as *simple*.
    """
    for signature in case["bip322_signatures"]:
        bip322.assert_as_valid(case["message"].encode(), case["address"], signature)
        assert bip322.verify(case["message"].encode(), case["address"], signature)


@pytest.mark.parametrize(
    "addr, msg, signature, verifies, der_len",
    [
        pytest.param(
            "bc1ppv609nr0vr25u07u95waq5lucwfm6tde4nydujnu8npg4q75mr5sxq8lt3",
            b"Hello World",
            "smpAUHd69PrJQEv+oKTfZ8l+WROBHuy9HKrbFCJu7U1iK2iiEy1vMU5EfMtjc"
            "+VSHM7aU0SDbak5IUZRVno2P5mjSafAQ==",
            True,
            None,
            id="simple_verify_and_falsify_taproot",
        ),
        pytest.param(
            "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
            b"probe-266",
            "AkYwQwIgdHvqo7c5BbXCr0O5xWkT1qoihgF5oaKXoFlzuegR+ZICHxoQGPcMK"
            "j+iUTymjR5tC+uN7arZcZHUv7BMyf6rwJoBIQLH8SADGWRClD2FiOAa7oQEI8xU"
            "/BUhUmo7hcKwy9WIcg==",
            True,
            69,
            id="verify_p2wpkh_signature_shorter_than_71_bytes",
        ),
        pytest.param(
            "3HSVzEhCFuH9Z3wvoWTexy7BMVVp3PjS6f",
            b"Hello World",
            "smpAkgwRQIhAMd2wZSY3x0V9Kr/NClochoTXcgDaGl3OObOR17yx3QQAiBVWxq"
            "NSS+CKen7bmJTG6YfJjsggQ4Fa2RHKgBKrdQQ+gEhAxa5UDdQCHSQHfKQv14yb"
            "cYm1C9y6b12xAuukWzSnS+w",
            False,
            None,
            id="simple_verify_and_falsify_p2sh_p2wpkh",
        ),
    ],
)
def test_rust_bitcoin_fixed_simple_signatures(
    addr: str, msg: bytes, signature: str, verifies: bool, der_len: int | None
) -> None:
    """Three fixed simple signatures rust-bitcoin's bip322 crate checks.

    Each is taken from its test in `src/lib.rs` at rust-bitcoin/bip322
    commit 12212d6f, and is run here with the message it signs and with
    a changed message: the first two verify, and no changed message
    does. The third is refused: BIP322's table allows the simple
    variant only for P2WPKH, P2WSH and P2TR, so a simple signature for
    a P2SH-P2WPKH address is not one the BIP asks a verifier to accept.
    The p2wpkh signature's DER encoding is 69 bytes, below the usual
    71 or 72, which is what its crate test pins.
    """
    assert bip322.verify(msg, addr, signature) is verifies
    assert not bip322.verify(msg + b" -- this should fail", addr, signature)
    if der_len is not None:
        sig = bip322.Sig.b64decode(signature)
        assert isinstance(sig.payload, Witness)
        assert len(bytes(sig.payload.stack[0])) - 1 == der_len


@pytest.mark.parametrize("case", _cases("full"), ids=_ids("full"))
def test_full_vector(case: dict[str, Any]) -> None:
    """A whole `to_sign` verifies, time locks and script_sig included.

    Ten script types, each signed with version 2, a lock time and a
    sequence: the fields the simple variant cannot carry, and the p2sh
    and p2sh-p2wsh cases the script_sig it has nowhere to put.
    """
    for signature in case["bip322_signatures"]:
        bip322.assert_as_valid(case["message"].encode(), case["address"], signature)


def _proof_of_funds_params() -> list[Any]:
    """Return the proof-of-funds vectors, named by what they show control of."""
    params = []
    for i, case in enumerate(GENERATED["proof_of_funds"]):
        types = {
            spent["type"] for group in case["additional_inputs"] for spent in group
        }
        params.append(pytest.param(case, id=vector_id(i, case["type"], *sorted(types))))
    return params


@pytest.mark.parametrize("case", _proof_of_funds_params())
def test_proof_of_funds_vector(case: dict[str, Any]) -> None:
    """A finalized psbt verifies, the utxos it shows control of included.

    Two of the three show a p2pkh or p2sh-p2wpkh output, which a psbt
    names with the whole funding transaction rather than with a
    `witness_utxo` -- and the generator wrote those transactions with a
    null tx_id and vout 0, which `OutPoint.assert_valid` refused until
    issue btclib-org/btclib#513. So these two are also the test that the refusal
    is gone: without it they never reach a script at all.
    """
    for signature in case["bip322_signatures"]:
        bip322.assert_as_valid(case["message"].encode(), case["address"], signature)


@pytest.mark.parametrize("version", [0, 2])
@pytest.mark.parametrize("wire", [False, True])
@pytest.mark.parametrize("field", ["matching", "missing", "empty", "different"])
def test_proof_of_funds_message_binding(version: int, wire: bool, field: str) -> None:
    """A present PSBT message must agree; omission stays accepted."""
    case = GENERATED["proof_of_funds"][0]
    msg = case["message"].encode()
    psbt = bip322.Sig.b64decode(case["bip322_signatures"][0]).payload
    assert isinstance(psbt, Psbt)
    if version == 2:
        psbt = psbt.to_v2()
    other = b"KQZF7M3GJBRW92YT"
    psbt.signed_message = {
        "matching": msg,
        "missing": None,
        "empty": b"",
        "different": other,
    }[field]
    built = bip322.Sig(psbt)
    signature = built.b64encode() if wire else built
    # A hex spelling is the same message as the bytes stored in the field.
    external = msg.hex() if version == 2 else msg
    if field in {"matching", "missing"}:
        bip322.assert_as_valid(external, case["address"], signature)
        assert bip322.verify(external, case["address"], signature)
    else:
        with pytest.raises(BTClibValueError, match="generic signed message") as caught:
            bip322.assert_as_valid(external, case["address"], signature)
        assert_secret_free(caught.value, [msg, other])
        assert not bip322.verify(external, case["address"], signature)


@pytest.mark.parametrize("msg", [b"", "öäüéàè 测试文本 😄".encode()])
def test_empty_and_utf8_proof_messages_are_bound_as_bytes(msg: bytes) -> None:
    """Empty and UTF-8 messages agree with their exact PSBT bytes."""
    script = serialize(["OP_1"])
    addr = p2wsh(script)
    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    psbt = Psbt.from_tx(bip322.to_sign(spend))
    psbt.inputs[0].witness_utxo = spend.vout[0]
    psbt.inputs[0].final_script_witness = Witness([script])
    psbt.signed_message = msg
    bip322.assert_as_valid(bytearray(msg), addr, bip322.Sig(psbt))
    psbt.signed_message = b"ZQC7JB9XF6P2M4RN"
    with pytest.raises(BTClibValueError, match="generic signed message"):
        bip322.assert_as_valid(memoryview(msg), addr, bip322.Sig(psbt))


@pytest.mark.parametrize("script_type", ["p2wsh", "p2sh-p2wsh", "p2tr"])
@pytest.mark.parametrize("form", ["executed", "unexecuted", "upgradeable", "pushed"])
def test_codesep_is_forbidden_in_revealed_witness_scripts(
    script_type: str, form: str
) -> None:
    """Required policy covers opcodes even in skipped script branches."""
    forms: dict[str, ScriptList] = {
        "executed": ["OP_CODESEPARATOR", "OP_1"],
        "unexecuted": ["OP_0", "OP_IF", "OP_CODESEPARATOR", "OP_ENDIF", "OP_1"],
        "upgradeable": ["OP_CODESEPARATOR", "OP_NOP4", "OP_1"],
        "pushed": [b"\xab", "OP_DROP", "OP_1"],
    }
    commands = forms[form]
    script = serialize(commands)
    if script_type == "p2tr":
        tree: TaprootScriptTree = [(0xC0, commands)]
        _, control = input_script_sig(WIF_PUB, tree, 0)
        addr = p2tr(output_pubkey(WIF_PUB, tree)[0])
        witness = Witness([script, control])
        script_sig = b""
    else:
        program = ScriptPubKey.from_address(p2wsh(script)).script
        addr = (
            address(serialize(["OP_HASH160", hash160(program), "OP_EQUAL"]))
            if script_type == "p2sh-p2wsh"
            else p2wsh(script)
        )
        witness = Witness([script])
        script_sig = serialize([program]) if script_type == "p2sh-p2wsh" else b""
    _, tx = _to_sign_of(
        b"required witness policy",
        addr,
        witness=witness,
        script_sig=script_sig,
        version=3 if form == "upgradeable" else 0,
    )
    signature = bip322.Sig(tx)
    if form == "pushed":
        bip322.assert_as_valid(b"required witness policy", addr, signature)
    else:
        with pytest.raises(BTClibValueError, match="CODESEPARATOR"):
            bip322.assert_as_valid(b"required witness policy", addr, signature)


@pytest.mark.parametrize("leaf_version", [0xC0, 0xC2])
def test_codesep_with_op_success_and_future_leaf_versions(leaf_version: int) -> None:
    """Known leaf policy precedes OP_SUCCESS; future leaves stay opaque."""
    commands: ScriptList = ["OP_SUCCESS80", b"\xab"]
    tree: TaprootScriptTree = [(leaf_version, commands)]
    _, control = input_script_sig(WIF_PUB, tree, 0)
    addr = p2tr(output_pubkey(WIF_PUB, tree)[0])
    signature = bip322.Sig(Witness([serialize_tapscript(commands), control]))
    if leaf_version == 0xC0:
        with pytest.raises(BTClibValueError, match="CODESEPARATOR"):
            bip322.assert_as_valid(b"policy precedence", addr, signature)
    else:
        with pytest.raises(InconclusiveError):
            bip322.assert_as_valid(b"policy precedence", addr, signature)


@pytest.mark.parametrize("wrapped", [False, True])
def test_codesep_bytes_in_unknown_witness_programs_stay_opaque(wrapped: bool) -> None:
    """Wrapped v1 is not taproot; native v2 is also an upgradeable program."""
    program = (b"\x51\x20" if wrapped else b"\x52\x20") + b"\x11" * 32
    script = (
        serialize(["OP_HASH160", hash160(program), "OP_EQUAL"]) if wrapped else program
    )
    addr = address(script)
    _, tx = _to_sign_of(
        b"opaque future program",
        addr,
        script_sig=serialize([program]) if wrapped else b"",
        witness=Witness([b"\xab"]),
    )
    with pytest.raises(InconclusiveError):
        bip322.assert_as_valid(b"opaque future program", addr, bip322.Sig(tx))


def test_proof_of_funds_applies_codesep_policy_to_additional_inputs() -> None:
    """A clean challenge does not exempt the other scripts in the proof."""
    msg = b"additional witness policy"
    challenge_script = serialize(["OP_1"])
    extra_script = serialize(["OP_CODESEPARATOR", "OP_1"])
    addr = p2wsh(challenge_script)
    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    psbt = Psbt.from_tx(
        bip322.to_sign(spend, extra_inputs=[TxIn(OutPoint(b"\x01" * 32, 0))])
    )
    psbt.inputs[0].witness_utxo = spend.vout[0]
    psbt.inputs[0].final_script_witness = Witness([challenge_script])
    psbt.inputs[1].witness_utxo = TxOut(
        1000, ScriptPubKey.from_address(p2wsh(extra_script))
    )
    psbt.inputs[1].final_script_witness = Witness([extra_script])
    with pytest.raises(BTClibValueError, match="CODESEPARATOR"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(psbt).b64encode())


def _taproot_annex_proof(
    msg: bytes, path: str, annex: bytes, hash_type: int
) -> tuple[str, Tx, Tx]:
    """Return a key- or script-path proof whose witness carries the annex."""
    if path == "key":
        addr = _address(WIF, "p2tr")
        spend, tx = _to_sign_of(msg, addr)
        digest = taproot_sig_hash(tx, 0, spend.vout, hash_type, 0, annex, b"")
        q = b58.prv_key_data_from_wif(WIF).q
        signature = ssa.sign_(digest, output_prvkey(q)).serialize()
        if hash_type != DEFAULT:
            signature += hash_type.to_bytes(1, "big")
        witness = Witness([signature, annex])
    else:
        scripts: dict[str, ScriptList] = {
            "script": ["OP_1"],
            "codesep": ["OP_CODESEPARATOR", "OP_1"],
            "false": ["OP_0"],
        }
        commands = scripts[path]
        tree: TaprootScriptTree = [(0xC0, commands)]
        _, control = input_script_sig(WIF_PUB, tree, 0)
        addr = p2tr(output_pubkey(WIF_PUB, tree)[0])
        witness = Witness([serialize(commands), control, annex])
        spend, tx = _to_sign_of(msg, addr)
    tx.vin[0].script_witness = witness
    return addr, spend, tx


@pytest.mark.parametrize("path", ["key", "script"])
@pytest.mark.parametrize("annex", [b"\x50", b"\x50\xab annex"])
@pytest.mark.parametrize("variant", ["simple", "full", "pof"])
def test_a_valid_taproot_annex_is_inconclusive(
    path: str, annex: bytes, variant: str
) -> None:
    """The reserved BIP341 extension is inconclusive in each proof variant."""
    msg = b"reserved taproot extension"
    addr, spend, tx = _taproot_annex_proof(msg, path, annex, DEFAULT)
    if variant == "simple":
        sig = bip322.Sig(tx.vin[0].script_witness)
    elif variant == "full":
        sig = bip322.Sig(tx)
    else:
        witness = tx.vin[0].script_witness
        psbt = Psbt.from_tx(tx)
        psbt.inputs[0].witness_utxo = spend.vout[0]
        psbt.inputs[0].final_script_witness = witness
        sig = bip322.Sig(psbt)
    encoded = sig.b64encode()
    for proof in (sig, encoded):
        with pytest.raises(InconclusiveError, match="annex"):
            bip322.assert_as_valid(msg, addr, proof)
        assert not bip322.verify(msg, addr, proof)
    assert sig.b64encode() == encoded


@pytest.mark.parametrize(
    "failure", ["annex-changed", "signature", "hash-type", "codesep", "false"]
)
def test_an_annex_does_not_hide_a_broken_required_rule(failure: str) -> None:
    """The annex cannot turn a bad signature or required policy inconclusive."""
    msg = b"required rules precede annex policy"
    path = failure if failure in {"codesep", "false"} else "key"
    hash_type = NONE if failure == "hash-type" else DEFAULT
    addr, _, tx = _taproot_annex_proof(msg, path, b"\x50", hash_type)
    if failure == "annex-changed":
        signature = tx.vin[0].script_witness.stack[0]
        tx.vin[0].script_witness = Witness([signature, b"\x50 changed"])
    elif failure == "signature":
        signature = tx.vin[0].script_witness.stack[0]
        changed = bytes([signature[0] ^ 1]) + signature[1:]
        tx.vin[0].script_witness = Witness([changed, b"\x50"])
    sig = bip322.Sig(tx)
    with pytest.raises((ValueError, BTClibRuntimeError, EccRuntimeError)) as error:
        bip322.assert_as_valid(msg, addr, sig)
    assert not isinstance(error.value, InconclusiveError)
    assert not bip322.verify(msg, addr, sig)


@pytest.mark.parametrize("annex_input", [0, 1])
@pytest.mark.parametrize("invalid_later", [False, True])
def test_annex_policy_checks_every_input_after_all_required_rules(
    annex_input: int, invalid_later: bool
) -> None:
    """An annex on any input is inconclusive.

    A later invalid input is still invalid.
    """
    msg = b"annex in a proof of funds"
    taproot_addr, _, taproot_tx = _taproot_annex_proof(msg, "script", b"\x50", DEFAULT)
    taproot_output = TxOut(1000, ScriptPubKey.from_address(taproot_addr))
    plain_script = serialize(["OP_1"])
    plain_output = TxOut(1000, ScriptPubKey.p2wsh(plain_script))
    outputs = [plain_output, plain_output]
    outputs[annex_input] = taproot_output
    addr = outputs[0].script_pub_key.address
    spend = bip322.to_spend(msg, outputs[0].script_pub_key.script)
    extra = [TxIn(OutPoint(bytes([i]) * 32, 0)) for i in (1, 2)]
    psbt = Psbt.from_tx(bip322.to_sign(spend, extra_inputs=extra))
    for i in range(2):
        psbt.inputs[i].witness_utxo = spend.vout[0] if i == 0 else outputs[i]
        psbt.inputs[i].final_script_witness = (
            taproot_tx.vin[0].script_witness
            if i == annex_input
            else Witness([plain_script])
        )
    last_script = serialize(["OP_0"] if invalid_later else ["OP_1"])
    psbt.inputs[2].witness_utxo = TxOut(1000, ScriptPubKey.p2wsh(last_script))
    psbt.inputs[2].final_script_witness = Witness([last_script])
    sig = bip322.Sig(psbt)
    if invalid_later:
        with pytest.raises((ValueError, BTClibRuntimeError, EccRuntimeError)) as error:
            bip322.assert_as_valid(msg, addr, sig)
        assert not isinstance(error.value, InconclusiveError)
    else:
        with pytest.raises(InconclusiveError, match="annex"):
            bip322.assert_as_valid(msg, addr, sig)
    assert not bip322.verify(msg, addr, sig)


@pytest.mark.parametrize("case", _cases("error"), ids=_ids("error"))
def test_error_vector(case: dict[str, str]) -> None:
    """Every error vector is refused, in the way its own `error_substr` says.

    That field is the vectors', and it splits them without a list of our
    own: where it reads "invalid signature" the reference had a
    signature to check and the check failed, which is `verify`'s False,
    and where it names the reading itself -- the base64, a length, a
    variant whose payload does not parse -- there was never a signature
    to check, and `verify` refuses it rather than reporting it as a
    forgery (issue btclib-org/btclib#2181).

    Both exceptions of the parse contract are expected, a
    `BTClibValueError` or a `BTClibRuntimeError`, and this file is not
    the place that decides which of the two malformed base64 turns into:
    the empty signature and the truncated `ful` payload both run out of
    octets, and answer one each (issue btclib-org/btclib#2197).
    """
    msg, addr = case["message"].encode(), case["address"]
    with pytest.raises((BTClibValueError, BTClibRuntimeError)):
        bip322.assert_as_valid(msg, addr, case["signature"])

    if case["error_substr"] == _CHECKED_AND_FAILED:
        assert not bip322.verify(msg, addr, case["signature"])
    else:
        with pytest.raises((BTClibValueError, BTClibRuntimeError)):
            bip322.verify(msg, addr, case["signature"])


@pytest.mark.parametrize("script_type", ["p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"])
@pytest.mark.parametrize("msg", [b"", b"Hello World", "öäüéàè 测试文本 😄".encode()])
def test_sign_and_verify(script_type: str, msg: bytes) -> None:
    """What `sign` writes, `verify` reads: the four single-key types.

    And the three refusals worth having beside it -- another message,
    another address, another signer -- because a verifier that accepts
    everything passes the first assertion too.
    """
    addr = _address(WIF, script_type)
    sig = bip322.sign(msg, b58.prv_key_data_from_wif(WIF), addr)
    assert sig.variant == (
        bip322.SIMPLE if script_type in _NATIVE_SEGWIT else bip322.FULL
    )

    text = sig.b64encode()
    assert bip322.verify(msg, addr, text)
    assert bip322.verify(msg, addr, sig)
    assert not bip322.verify(msg + b"!", addr, text)
    assert not bip322.verify(msg, _address(OTHER_WIF, script_type), text)
    other = _address(OTHER_WIF, script_type)
    assert not bip322.verify(
        msg, addr, bip322.sign(msg, b58.prv_key_data_from_wif(OTHER_WIF), other)
    )


@pytest.mark.parametrize("script_type", ["p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"])
def test_a_wif_signs_as_the_key_it_reads_to(
    script_type: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`sign` reads a WIF `str` as `b58.prv_key_data_from_wif` does.

    The auxiliary randomness of BIP340 is fixed, so that the p2tr
    signature is a function of the key and the hash as the ECDSA ones are.
    """
    monkeypatch.setattr(ssa, "sign_", partial(ssa.sign_, aux=bytes(32)))
    msg, addr = b"Hello World", _address(WIF, script_type)
    sig = bip322.sign(msg, WIF, addr)
    assert sig == bip322.sign(msg, b58.prv_key_data_from_wif(WIF), addr)
    assert bip322.verify(msg, addr, sig)
    with pytest.raises(BTClibValueError, match="mismatch between private key"):
        bip322.sign(msg, OTHER_WIF, addr)


def test_a_regtest_wif_signs_for_its_address_as_it_is() -> None:
    """The key's network is not read: a regtest WIF reads as testnet."""
    msg = b"regtest"
    wif = wif_from_prv_key(b58.prv_key_data_from_wif(WIF).q, "regtest", True)
    assert b58.prv_key_data_from_wif(wif).network == "testnet"
    regtest_key = b58.prv_key_data_from_wif(wif, "regtest")
    addr = p2wpkh(regtest_key.pub)
    assert addr.startswith("bcrt1")
    sig = bip322.sign(msg, wif, addr)
    assert sig == bip322.sign(msg, regtest_key, addr)
    assert bip322.verify(msg, addr, sig)


def test_sign_refuses_a_key_that_is_neither_a_wif_nor_parsed() -> None:
    """A str that is no WIF is the parser's refusal; another type, a type error.

    Bytes and a bare scalar spell a scalar in btclib, not a WIF; a bool
    is an int, and refused as one.
    """
    addr = _address(WIF, "p2wpkh")
    with pytest.raises(NotAPrvKeyError):
        bip322.sign(b"", "not a wif", addr)
    wif_bytes = WIF.encode("ascii")
    for prv_key in (wif_bytes, bytearray(wif_bytes), 1, True, None):
        with pytest.raises(BTClibTypeError, match="invalid prv_key type: "):
            bip322.sign(b"", prv_key, addr)  # type: ignore[arg-type]


def _wif_payload(scalar: bytes, flag: bytes) -> str:
    """Return the mainnet WIF spelling of a scalar and a compression byte."""
    return b58encode_check(b"\x80" + scalar + flag).decode("ascii")


_SCALAR = b58.prv_key_data_from_wif(WIF).q.to_bytes(32, "big")
_N = secp256k1.n.to_bytes(32, "big")
_XPRV = rootxprv_from_seed(bytes.fromhex("8f6e1b9a2c4d7e3f0a5b6c8d9e1f2a3b"))
# the key field of an xprv is 0x00 and the 32-byte key, last in its payload
_XPRV_KEY = b58decode_check(_XPRV)[-32:]

# a string a caller may pass for a key, each one character or one field
# away from a WIF, the refusal its reading ends in, and the key it holds
_NEAR_KEYS: dict[str, tuple[str, type[BTClibValueError], bytes]] = {
    "checksum character changed": (
        WIF[:-1] + ("j" if WIF[-1] != "j" else "k"),
        NotAPrvKeyError,
        _SCALAR,
    ),
    "non-base58 character": (
        f"{WIF[:20]}0{WIF[21:]}",
        NotAPrvKeyError,
        _SCALAR,
    ),
    "scalar n": (_wif_payload(_N, b"\x01"), InvalidPrvKeyError, _N),
    "compression byte 0x02": (
        _wif_payload(_SCALAR, b"\x02"),
        InvalidPrvKeyError,
        _SCALAR,
    ),
    "xprv": (_XPRV, NotAPrvKeyError, _XPRV_KEY),
}


@pytest.mark.parametrize("name", list(_NEAR_KEYS))
def test_sign_refuses_a_near_key_without_echoing_it(name: str) -> None:
    """A mistyped WIF or a key in the wrong place is refused secret-free."""
    text, error, key = _NEAR_KEYS[name]
    with pytest.raises(error) as caught:
        bip322.sign(b"", text, _address(WIF, "p2wpkh"))
    assert_secret_free(
        caught.value,
        [text, text.encode("ascii"), key, str(int.from_bytes(key, "big"))],
    )


def test_sign_refuses_a_key_of_another_type_without_echoing_it() -> None:
    """Bytes or an int holding a key are refused by type name alone."""
    wif_bytes = WIF.encode("ascii")
    q = int.from_bytes(_SCALAR, "big")
    secrets: list[str | bytes] = [WIF, wif_bytes, _SCALAR, str(q)]
    for prv_key in (wif_bytes, bytearray(wif_bytes), _SCALAR, q):
        with pytest.raises(BTClibTypeError, match="invalid prv_key type: ") as caught:
            bip322.sign(b"", prv_key, _address(WIF, "p2wpkh"))  # type: ignore[arg-type]
        assert_secret_free(caught.value, secrets)


@pytest.mark.parametrize(
    "case", [c for c in _cases("simple") if c["type"] == "p2wpkh"], ids=str
)
def test_signing_reproduces_the_ecdsa_vectors(case: dict[str, Any]) -> None:
    """Our p2wpkh simple signatures are the vectors', byte for byte.

    RFC6979 makes an ECDSA signature a function of the key and the hash,
    so a construction that agrees with the BIP's reference
    implementation agrees down to the base64. The p2wpkh simple case is
    the only comparable one: p2tr signs with BIP340 auxiliary
    randomness and is a different 64 bytes every time, and every *full*
    vector sets a version and a lock time that `sign` does not.
    """
    sig = bip322.sign(
        case["message"].encode(),
        b58.prv_key_data_from_wif(case["private_keys"][0]),
        case["address"],
    )
    assert sig.b64encode() in case["bip322_signatures"]


def test_sign_refuses_an_address_the_key_does_not_own() -> None:
    """A key that does not open the address is refused before it signs."""
    for script_type in ("p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"):
        with pytest.raises(BTClibValueError, match="mismatch between private key"):
            bip322.sign(
                b"", b58.prv_key_data_from_wif(OTHER_WIF), _address(WIF, script_type)
            )


def test_sign_refuses_a_script_no_single_key_satisfies() -> None:
    """p2wsh is not one of the four, and says so rather than signing."""
    script = serialize(
        ["OP_1", b58.prv_key_data_from_wif(WIF).pub.sec, "OP_1", "OP_CHECKMULTISIG"]
    )
    with pytest.raises(BTClibValueError, match="mismatch between private key"):
        bip322.sign(b"", b58.prv_key_data_from_wif(WIF), p2wsh(script))


def test_sign_refuses_an_uncompressed_key_for_segwit() -> None:
    """An uncompressed key owns a p2pkh address and no other.

    Segwit has no uncompressed spelling, so the three other types are a
    mismatch rather than a signature nobody can verify.
    """
    wif = wif_from_prv_key(
        b58.prv_key_data_from_wif(WIF).q, "mainnet", compressed=False
    )
    data = b58.prv_key_data_from_wif(wif)
    assert bip322.verify(b"", p2pkh(data.pub), bip322.sign(b"", data, p2pkh(data.pub)))
    for script_type in ("p2wpkh", "p2sh-p2wpkh", "p2tr"):
        with pytest.raises(BTClibValueError, match="mismatch between private key"):
            bip322.sign(b"", b58.prv_key_data_from_wif(wif), _address(WIF, script_type))


def test_multisig_is_signed_through_the_witness_it_needs() -> None:
    """The documented route for a script `sign` does not cover.

    A 2-of-2 p2wsh: the hash is `sig_hash.segwit_v0` over the witness
    script, each key signs it, and the stack -- BIP147's empty dummy,
    the signatures in script order, the witness script -- is a `Sig` of
    the simple variant. Which is the shape the vectors verify, arrived
    at from the other side.
    """
    keys = [
        b58.prv_key_data_from_wif(wif, compressed=True).pub.sec
        for wif in (WIF, OTHER_WIF)
    ]
    witness_script = serialize(["OP_2", *keys, "OP_2", "OP_CHECKMULTISIG"])
    addr = p2wsh(witness_script)
    msg = b"two keys, one message"

    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    tx = bip322.to_sign(spend)
    msg_hash = segwit_v0(witness_script, tx, 0, ALL, 0)
    signatures = [
        dsa_sign(msg_hash, wif)
        for wif in (WIF, OTHER_WIF)  # script order
    ]
    sig = bip322.Sig(Witness([b"", *signatures, witness_script]))

    assert sig.variant == bip322.SIMPLE
    assert bip322.verify(msg, addr, sig.b64encode())
    assert not bip322.verify(msg, addr, bip322.Sig(Witness([b"", *signatures])))


def dsa_sign(msg_hash: bytes, wif: str) -> bytes:
    """Return the DER signature of the hash, SIGHASH_ALL appended."""
    q = b58.prv_key_data_from_wif(wif).q
    return dsa.sign_(msg_hash, q).serialize() + ALL.to_bytes(1, "big")


@pytest.mark.parametrize("rf", [27, 31], ids=["uncompressed", "compressed"])
def test_a_legacy_signature_recovering_no_key_is_false(
    rf: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A well-formed BMS signature whose recovered key is infinity is False.

    With r the generator's x and s the message's own reduced hash, the
    first key id names R = G, so recovery computes s*G - s*G. The Python
    arm refuses that with a runtime error, which is ecc's under
    a btclib carrying issue btclib-org/btclib#2282 and no
    `BTClibRuntimeError`; `verify` answers every refusal of a well-formed
    signature False, whichever library raised it.
    """
    no_bindings(monkeypatch)
    msg = b"no key"
    c = int.from_bytes(reduce_to_hlen(magic_message(msg)), "big") % secp256k1.n
    sig = dsa.Sig(secp256k1.G[0] % secp256k1.n, c, check_validity=False)
    legacy = bms.Sig(rf, sig, check_validity=False).b64encode()
    assert not bip322.verify(msg, p2pkh(WIF_PUB), legacy)


def test_legacy_signature_is_accepted_for_p2pkh_alone() -> None:
    """BMS is BIP322's legacy variant, and only for the address it names.

    btclib's own BMS accepts a compressed p2pkh signature for the two
    p2wpkh spellings, which is Electrum's extension; BIP322 restricts
    the legacy variant to p2pkh, so a segwit address is refused here
    whatever `btclib.bms` would say of it.
    """
    msg = b"legacy"
    legacy = bms.sign(msg, b58.prv_key_data_from_wif(WIF)).b64encode()
    assert bms.verify(msg, p2wpkh(WIF_PUB), legacy)

    assert bip322.verify(msg, p2pkh(WIF_PUB), legacy)
    assert not bip322.verify(msg, p2wpkh(WIF_PUB), legacy)
    assert not bip322.verify(msg, p2pkh(WIF_PUB), legacy, legacy=False)
    assert not bip322.verify(b"another", p2pkh(WIF_PUB), legacy)

    # assert_as_valid's own legacy default, not verify's: verify always
    # forwards its own `legacy` argument explicitly, so nothing above
    # reaches assert_as_valid's default unless called directly
    bip322.assert_as_valid(msg, p2pkh(WIF_PUB), legacy)

    # and the variant does not depend on how the signature is held.
    # Which branch runs was decided by `isinstance(sig, (str, bytes))`,
    # a list of spellings where the question is whether the signature is
    # still text to be read: a bytearray answered that list falsely and
    # went down the BIP322 branch, where it is not a BIP322 signature at
    # all (issue btclib-org/btclib#1238)
    octets = legacy.encode("ascii")
    for spelling in (octets, bytearray(octets), memoryview(octets)):
        assert bip322.verify(msg, p2pkh(WIF_PUB), spelling)
        assert not bip322.verify(msg, p2wpkh(WIF_PUB), spelling)


def test_a_simple_signature_is_not_65_octets() -> None:
    """The size that tells a BMS signature from a witness stack.

    The shortest witness stack is a lone BIP340 signature: one element,
    a 64-byte push, 66 octets with the count and the length. So nothing
    a BIP322 signature encodes is 65 octets long, which is what makes
    the prefixless case decidable.
    """
    addr = _address(WIF, "p2tr")
    shortest = bip322.sign(b"", b58.prv_key_data_from_wif(WIF), addr)
    assert len(shortest.serialize()) == 66


def test_sig_round_trip() -> None:
    """Each variant survives b64encode and b64decode, and keeps its name."""
    msg = b"round trip"
    for script_type, variant in (("p2wpkh", bip322.SIMPLE), ("p2pkh", bip322.FULL)):
        sig = bip322.sign(
            msg, b58.prv_key_data_from_wif(WIF), _address(WIF, script_type)
        )
        text = sig.b64encode()
        assert text[:3] == variant
        assert bip322.Sig.b64decode(text) == sig
        assert bip322.Sig.b64decode(text.encode("ascii")) == sig
        assert bip322.Sig.b64decode(f"  {text}  ") == sig

    psbt_sig = bip322.Sig(Psbt.from_tx(bip322.to_sign(bip322.to_spend(msg, b"\x6a"))))
    assert psbt_sig.variant == bip322.PROOF_OF_FUNDS
    assert bip322.Sig.b64decode(psbt_sig.b64encode()) == psbt_sig


def test_sig_is_frozen_and_check_validity_defaults_to_true() -> None:
    """The one field is frozen, and serialize/b64encode/b64decode refuse.

    A `Tx` payload built with `check_validity=False` is the same kind of
    invalid object the other profiles' `Sig`-like classes use to pin this
    default: nothing before this test assigned to `Sig.payload`, and
    nothing called any of the three at their default check_validity
    instead of passing the keyword explicitly.
    """
    msg, addr = b"frozen", _address(WIF, "p2pkh")
    sig = bip322.sign(msg, b58.prv_key_data_from_wif(WIF), addr)
    with pytest.raises(dataclasses.FrozenInstanceError):
        sig.payload = sig.payload  # type: ignore[misc]

    invalid_tx = Tx(1, 0, [], [], check_validity=False)
    invalid = bip322.Sig(invalid_tx)
    with pytest.raises(BTClibValueError):
        invalid.serialize()
    invalid.serialize(check_validity=False)
    with pytest.raises(BTClibValueError):
        invalid.b64encode()
    invalid.b64encode(check_validity=False)
    data = invalid.serialize(check_validity=False)
    with pytest.raises(BTClibValueError):
        bip322.Sig.b64decode(bip322.FULL + base64.b64encode(data).decode("ascii"))
    bip322.Sig.b64decode(
        bip322.FULL + base64.b64encode(data).decode("ascii"), check_validity=False
    )


def test_b64decode_refuses_what_is_not_base64() -> None:
    """A prefix is stripped, a bad encoding is named, and nothing is guessed."""
    with pytest.raises(BTClibValueError, match="invalid base64 encoding"):
        bip322.Sig.b64decode("smp not base64 at all")
    with pytest.raises(BTClibValueError, match="invalid base64 encoding"):
        bip322.Sig.b64decode("full!!!!")
    with pytest.raises(BTClibValueError, match="non-ascii character in base64"):
        bip322.Sig.b64decode("pof☃")

    # a character outside the base64 alphabet embedded in an otherwise
    # decodable string, not one that breaks decoding outright: `!!!!`
    # and `☃` above fail regardless of `validate`, where a stray
    # newline is stripped and silently decoded under `validate=False`
    # and is what `validate=True` is actually for
    sig = bip322.sign(b"x", b58.prv_key_data_from_wif(WIF), _address(WIF, "p2pkh"))
    text = sig.b64encode()
    smuggled = text[:10] + "\n" + text[10:]
    with pytest.raises(BTClibValueError, match="invalid base64 encoding"):
        bip322.Sig.b64decode(smuggled)


POF_MAX_SIZE = bip322._MAX_PAYLOAD_SIZES[bip322.PROOF_OF_FUNDS]

# the address the proofs of funds below spend: a p2wsh of `OP_1`, which
# the finalized witness `[OP_1]` satisfies with no key
_POF_ADDR = p2wsh(b"\x51")


def _payload_of_size(variant: str, size: int) -> bytes:
    """Return a payload of the variant that serializes to `size` octets.

    One witness element, or the value of one unknown global record of a
    psbt, takes what is left over, and its length takes five octets at
    these sizes. The proof of funds is a valid one for `_POF_ADDR` and
    the empty message.
    """
    spend = bip322.to_spend(b"", ScriptPubKey.from_address(_POF_ADDR).script)
    if variant == bip322.SIMPLE:
        # the element count, then the element's length
        return Witness([b"\x01" * (size - 1 - 5)]).serialize()
    if variant == bip322.FULL:
        # the empty element's one-octet length becomes a five-octet one
        rest = bip322.to_sign(spend, witness=Witness([b""]))
        filler = size - len(rest.serialize(include_witness=True)) - 4
        tx = bip322.to_sign(spend, witness=Witness([b"\x01" * filler]))
        return tx.serialize(include_witness=True)
    psbt = bip322.to_sign_psbt(b"", _POF_ADDR)
    psbt.inputs[0].witness_utxo = spend.vout[0]
    psbt.inputs[0].final_script_witness = Witness([b"\x51"])
    # the key's length, the key, then the value's length
    psbt.unknown = {b"\x7f": b"\x01" * (size - len(psbt.serialize()) - 1 - 1 - 5)}
    return psbt.serialize()


def _assert_too_long(variant: str, text: str, match: str) -> None:
    """Assert how `b64decode`, `verify` and `assert_as_valid` refuse it.

    Over its bound a simple or a full signature is invalid, and a proof
    of funds is inconclusive, which `verify` answers False for.
    """
    with pytest.raises(BTClibValueError, match=match) as refused:
        bip322.Sig.b64decode(text)
    is_pof = variant == bip322.PROOF_OF_FUNDS
    assert isinstance(refused.value, InconclusiveError) == is_pof
    if is_pof:
        assert not bip322.verify(b"", _POF_ADDR, text)
        with pytest.raises(InconclusiveError, match=match):
            bip322.assert_as_valid(b"", _POF_ADDR, text)
    else:
        with pytest.raises(BTClibValueError, match=match) as refused:
            bip322.verify(b"", _POF_ADDR, text)
        assert not isinstance(refused.value, InconclusiveError)


_BOUNDS = [
    (bip322.SIMPLE, MAX_BLOCK_WEIGHT),
    (bip322.FULL, MAX_BLOCK_WEIGHT),
    (bip322.PROOF_OF_FUNDS, POF_MAX_SIZE),
]


@pytest.mark.parametrize("variant, max_size", _BOUNDS)
def test_b64decode_bounds_the_text_before_decoding(
    variant: str, max_size: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The base64 of a payload at the bound is read, a character more is not.

    The bounds are `bip322._MAX_PAYLOAD_SIZES`'s (issue #744). One
    character over, the text is not base64, which is what a proof of
    funds is refused for; a group over, it is canonical base64 of three
    octets more.
    """
    data = _payload_of_size(variant, max_size)
    assert len(data) == max_size
    prefixes = [variant, ""] if variant == bip322.SIMPLE else [variant]
    text = base64.b64encode(data).decode("ascii")
    for prefix in prefixes:
        assert bip322.Sig.b64decode(prefix + text).serialize() == data

    # neither `_is_bms` nor `Sig.b64decode` decodes the text
    decoded: list[str] = []
    monkeypatch.setattr(bip322, "_b64decode", decoded.append)
    for prefix in prefixes:
        one_over = prefix + text + "A"
        if variant == bip322.PROOF_OF_FUNDS:
            not_canonical = "^invalid base64 encoding: not canonical$"
            with pytest.raises(BTClibValueError, match=not_canonical) as e:
                bip322.verify(b"", _POF_ADDR, one_over)
            assert not isinstance(e.value, InconclusiveError)
        else:
            too_long = f"^{variant} signature too long: {len(text) + 1} base64 "
            _assert_too_long(variant, one_over, too_long)

    over = base64.b64encode(data + b"\x01" * 3).decode("ascii")
    too_long = f"^{variant} signature too long: {len(over)} base64 characters"
    for prefix in prefixes:
        _assert_too_long(variant, prefix + over, too_long)
    assert not decoded


@pytest.mark.parametrize("variant, max_size", _BOUNDS)
def test_b64decode_bounds_the_payload_after_decoding(
    variant: str, max_size: int
) -> None:
    """A payload one octet over the bound has a text within it.

    The longest text the bound admits holds up to two octets more.
    """
    over = _payload_of_size(variant, max_size + 1)
    text = variant + base64.b64encode(over).decode("ascii")
    match = f"^{variant} signature too long: {max_size + 1} octets, over {max_size}$"
    _assert_too_long(variant, text, match)


def test_a_valid_proof_of_funds_over_the_bound_is_inconclusive() -> None:
    """A valid proof's text at the bound verifies; one octet longer cannot.

    The text of a proof over the bound is inconclusive, as
    `bip322._MAX_PAYLOAD_SIZES` says, and `verify` answers False for it
    (issue #744). The bound is on text alone: the same proof as a `Sig`
    verifies.
    """
    at_bound = _payload_of_size(bip322.PROOF_OF_FUNDS, POF_MAX_SIZE)
    text = bip322.PROOF_OF_FUNDS + base64.b64encode(at_bound).decode("ascii")
    assert bip322.verify(b"", _POF_ADDR, text)

    over = _payload_of_size(bip322.PROOF_OF_FUNDS, POF_MAX_SIZE + 1)
    assert bip322.verify(b"", _POF_ADDR, bip322.Sig(Psbt.parse(over)))
    text = bip322.PROOF_OF_FUNDS + base64.b64encode(over).decode("ascii")
    assert not bip322.verify(b"", _POF_ADDR, text)


def test_a_proof_of_funds_over_the_bound_is_still_base64() -> None:
    """Text over the bound that is not canonical base64 is refused as such.

    It is not a proof of funds that today's limit cannot read, so it is
    invalid rather than inconclusive, and `verify` raises for it.
    """
    # one base64 group over the bound
    size = len(base64.b64encode(b"\x00" * POF_MAX_SIZE)) + 4
    not_canonical = [
        "!" * size,
        "=" * size,
        # not a multiple of four
        "A" * (size + 1),
        "A" * (size + 2),
        # the bits the last character leaves over are not zero
        "A" * (size - 4) + "AB==",
        "A" * (size - 4) + "AAB=",
        # padding in the middle, and three of it
        "A" * (size - 8) + "AA==AAAA",
        "A" * (size - 4) + "A===",
    ]
    for text in not_canonical:
        with pytest.raises(BTClibValueError, match="^invalid base64 encoding") as e:
            bip322.verify(b"", _POF_ADDR, bip322.PROOF_OF_FUNDS + text)
        assert not isinstance(e.value, InconclusiveError)
    # the canonical texts of the same length are the inconclusive ones:
    # each character that leaves zero bits over before the padding
    last_groups = [f"AA{c}=" for c in "AEIMQUYcgkosw048"]
    last_groups += [f"A{c}==" for c in "AQgw"]
    for last_group in last_groups:
        canonical = bip322.PROOF_OF_FUNDS + "A" * (size - 4) + last_group
        with pytest.raises(InconclusiveError):
            bip322.Sig.b64decode(canonical)
        assert not bip322.verify(b"", _POF_ADDR, canonical)


def test_only_ascii_whitespace_is_stripped_from_a_signature() -> None:
    """A BIP322 signature and a legacy one, each padded both ways.

    The legacy one is `_is_bms`'s to recognise, so the padding it keeps
    makes the text neither, and it is refused as text no encoding here
    reads, where btclib's own BMS decoder would have stripped it.
    """
    msg = b"padded"
    prv_key = b58.prv_key_data_from_wif(WIF)
    segwit = _address(WIF, "p2wpkh")
    sig = bip322.sign(msg, prv_key, segwit).b64encode()
    legacy = bms.sign(msg, prv_key).b64encode()
    for addr, text in ((segwit, sig), (p2pkh(WIF_PUB), legacy)):
        assert bip322.verify(msg, addr, string.whitespace + text + string.whitespace)
        for pad in NOT_STRIPPED:
            with pytest.raises(
                BTClibValueError, match="(invalid|non-ascii character in) base64"
            ):
                bip322.verify(msg, addr, pad + text + pad)


def test_is_bms_is_the_exact_65_octets_and_nothing_shorter() -> None:
    """A legacy-looking signature is 65 octets exactly, not merely no more.

    `_is_bms` only sniffs the size to route `assert_as_valid`'s `legacy`
    branch; whichever way it decides, a real check waits downstream.
    But the two downstream checks are not the same one: a base64 blob
    that decodes to fewer than 65 octets is short for `Witness.parse`
    (BIP322, `_is_bms` correctly says no) in one wrong way, and short
    for `bms.Sig.parse` (`_is_bms` wrongly saying yes) in another --
    which is what tells a weakened `<=` apart from `==` here.
    """
    addr = _address(WIF, "p2pkh")
    short = base64.b64encode(b"x" * 40).decode()
    with pytest.raises(BTClibValueError, match="not enough binary data"):
        bip322.assert_as_valid(b"hello", addr, short, legacy=True)


def _vector_signatures(*, padded: bool) -> list[Any]:
    """Return every vector signature whose base64 is padded, or is not."""
    groups = {
        "simple": _cases("simple"),
        "full": _cases("full"),
        "pof": GENERATED["proof_of_funds"],
    }
    return [
        pytest.param(case, signature, id=vector_id(i, name, case["type"], j))
        for name, group in groups.items()
        for i, case in enumerate(group)
        for j, signature in enumerate(case["bip322_signatures"])
        if signature.endswith("=") == padded
    ]


@pytest.mark.parametrize("case, signature", _vector_signatures(padded=True))
def test_a_padding_bit_set_is_refused(case: dict[str, Any], signature: str) -> None:
    """A padded vector with a bit set that its bytes do not hold is refused.

    `validate=True` reads it as the signature it was altered from, and
    Bitcoin Core's `DecodeBase64` refuses it (issue #114).
    """
    altered = padding_bits_set(signature)
    msg = case["message"].encode()
    for sig in (altered, altered.encode("ascii")):
        with pytest.raises(
            BTClibValueError, match="^invalid base64 encoding: not canonical$"
        ):
            bip322.Sig.b64decode(sig)
        with pytest.raises(
            BTClibValueError, match="^invalid base64 encoding: not canonical$"
        ):
            bip322.verify(msg, case["address"], sig)


@pytest.mark.parametrize("case, signature", _vector_signatures(padded=False))
def test_excess_padding_is_refused(case: dict[str, Any], signature: str) -> None:
    """An `=` after a whole group is refused, as Core refuses it.

    CPython and PyPy 3.11 read it under `validate=True` as the signature
    without the `=`, and later interpreters refuse it themselves (issue
    #114).
    """
    with pytest.raises(BTClibValueError, match=EXCESS_PADDING):
        bip322.Sig.b64decode(f"{signature}=")


def test_a_legacy_signature_is_read_in_its_canonical_form_alone() -> None:
    """`_is_bms` recognises the canonical text of 65 octets and no other.

    The same octets with a padding bit set are not recognised, so the
    text reaches `Sig.b64decode`, which refuses it (issue #114).
    """
    msg = b"canonical"
    legacy = bms.sign(msg, b58.prv_key_data_from_wif(WIF)).b64encode()
    assert bip322._is_bms(legacy)
    assert bip322.verify(msg, p2pkh(WIF_PUB), legacy)

    altered = padding_bits_set(legacy)
    assert base64.b64decode(altered, validate=True) == base64.b64decode(legacy)
    assert not bip322._is_bms(altered)
    with pytest.raises(
        BTClibValueError, match="^invalid base64 encoding: not canonical$"
    ):
        bip322.verify(msg, p2pkh(WIF_PUB), altered)

    # a text of the same length with a character outside ASCII is not one
    # either, and `Sig.b64decode` is what names the character
    foreign = legacy[:-1] + "\N{NO-BREAK SPACE}"
    assert not bip322._is_bms(foreign)
    with pytest.raises(
        BTClibValueError,
        match=f"^non-ascii character in base64 signature at position {len(legacy) - 1}$",
    ):
        bip322.verify(msg, p2pkh(WIF_PUB), foreign)


def _to_sign_of(msg: bytes, addr: str, **kwargs: Any) -> tuple[Tx, Tx]:
    """Return (to_spend, to_sign) for an address, the keywords passed on."""
    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    return spend, bip322.to_sign(spend, **kwargs)


def test_shape_of_to_sign_is_checked() -> None:
    """Every field BIP322 fixes is a refusal when it is something else."""
    msg, addr = b"shape", _address(WIF, "p2wpkh")
    signed = bip322.sign(msg, b58.prv_key_data_from_wif(WIF), addr)
    spend, tx = _to_sign_of(msg, addr, witness=signed.payload)

    other = bip322.to_spend(b"other", ScriptPubKey.from_address(addr).script)
    tx.vin[0].prev_out = OutPoint(other.id, 0)
    with pytest.raises(BTClibValueError, match="does not spend to_spend"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))

    _, tx = _to_sign_of(msg, addr, witness=signed.payload)
    tx.vout.append(TxOut(0, b"\x6a"))
    with pytest.raises(BTClibValueError, match="outputs in to_sign"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))

    _, tx = _to_sign_of(msg, addr, witness=signed.payload)
    tx.vout[0] = TxOut(1, b"\x6a")
    with pytest.raises(BTClibValueError, match="not the OP_RETURN"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))

    _, tx = _to_sign_of(msg, addr, witness=signed.payload)
    tx.vin.append(TxIn(OutPoint(spend.id, 0), b"", 0))
    with pytest.raises(BTClibValueError, match="utxos for"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))

    _, tx = _to_sign_of(msg, addr, witness=signed.payload)
    tx.vin.clear()
    with pytest.raises(BTClibValueError, match="no input in to_sign"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))

    # zero outputs, not only two: `len(tx.vout) != 1` weakened to `> 1`
    # would let a to_sign with none at all through this check, past the
    # `tx.vout[0]` right after it that a real answer never reaches empty
    spend, tx = _to_sign_of(msg, addr, witness=signed.payload)
    tx.vout.clear()
    with pytest.raises(BTClibValueError, match="outputs in to_sign"):
        bip322._assert_shape(tx, spend, list(spend.vout))

    # a script that is not the OP_RETURN, sorting below it and above it:
    # `!= _OP_RETURN` weakened to `<` or to `>` each miss the direction
    # the vector above does not move in ("\x6a" itself, an equal script
    # excluded by the `.value` check next to it instead)
    for wrong_script in (b"\x00", b"\xff"):
        _, tx = _to_sign_of(msg, addr, witness=signed.payload)
        tx.vout[0] = TxOut(0, wrong_script)
        with pytest.raises(BTClibValueError, match="not the OP_RETURN"):
            bip322.assert_as_valid(msg, addr, bip322.Sig(tx))

    # more utxos than inputs, not only fewer: `!= len(tx.vin)` weakened
    # to `< len(tx.vin)` would accept the extra one silently
    spend, tx = _to_sign_of(msg, addr, witness=signed.payload)
    with pytest.raises(BTClibValueError, match="utxos for"):
        bip322._assert_shape(tx, spend, list(spend.vout) * 2)

    # the error message names the first input, which a second one on
    # the same tx tells apart from the last: `tx.vin[0]` weakened to
    # `tx.vin[-1]` in the f-string alone still raises on the same
    # condition, and only the wrong hex in the message gives it away
    spend, tx = _to_sign_of(msg, addr, witness=signed.payload)
    other_id = bytes(range(32))
    tx.vin[0].prev_out = OutPoint(other_id, 0)
    tx.vin.append(TxIn(OutPoint(spend.id, 0), b"", 0))
    with pytest.raises(
        BTClibValueError, match="^the first input does not spend to_spend$"
    ):
        bip322._assert_shape(tx, spend, [spend.vout[0], spend.vout[0]])


def test_a_version_that_is_not_0_or_2_is_inconclusive() -> None:
    """BIP322's upgradeable rules are a third state, not a refusal.

    The version is the one of them a signature can carry without a
    script to go with it, and it is `InconclusiveError` rather than the
    `BTClibValueError` an invalid signature is -- while `verify` answers
    False for both, an inconclusive signature not being a valid one.
    """
    msg, addr = b"version", _address(WIF, "p2wpkh")
    spend, tx = _to_sign_of(msg, addr, version=1)
    key = b58.prv_key_data_from_wif(WIF)
    signature = dsa.sign_(from_tx(spend.vout, tx, 0, ALL), key.q).serialize() + b"\x01"
    tx.vin[0].script_witness = Witness([signature, key.pub.sec])

    with pytest.raises(InconclusiveError, match="BIP322 allows 0 and 2"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))
    assert not bip322.verify(msg, addr, bip322.Sig(tx))


def test_an_unknown_witness_version_is_inconclusive() -> None:
    """A segwit v2 output is anyone-can-spend, and no proof of anything.

    Which is the second half of the same state: the script *succeeds*,
    the engine's required rules are satisfied, and it is the
    upgradeable rules that refuse it -- so the answer is inconclusive
    and not invalid.
    """
    msg = b"from the future"
    script_pub_key = b"\x52\x14" + hash160(b"whatever")
    addr = address(script_pub_key)
    spend = bip322.to_spend(msg, script_pub_key)
    sig = bip322.Sig(bip322.to_sign(spend, witness=Witness([b"\x01"])))

    with pytest.raises(InconclusiveError, match="upgradeable rule"):
        bip322.assert_as_valid(msg, addr, sig)
    assert not bip322.verify(msg, addr, sig)


@pytest.mark.parametrize("version", [1, 3])
def test_a_failing_script_is_invalid_even_with_an_upgradeable_version(
    version: int,
) -> None:
    """Required rules take precedence over an unknown transaction version."""
    msg, addr = b"required before upgradeable", _address(WIF, "p2wpkh")
    signed = bip322.sign(
        msg, b58.prv_key_data_from_wif(OTHER_WIF), _address(OTHER_WIF, "p2wpkh")
    )
    _, tx = _to_sign_of(msg, addr, witness=signed.payload, version=version)
    with pytest.raises(ValueError) as caught:
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))
    assert not isinstance(caught.value, InconclusiveError)


@pytest.mark.parametrize(
    "script_pub_key, script_sig, is_witness",
    [
        (ScriptPubKey.p2pkh(WIF_PUB).script, b"", False),
        (b"\x51", b"", False),
        (b"\x00\x14" + b"\x11" * 20, b"", True),
        (b"\x00\x20" + b"\x11" * 32, b"", True),
        (b"\x51\x20" + b"\x11" * 32, b"", True),
        (b"\x52\x02\x11\x22", b"", True),
        *[
            (
                serialize(["OP_HASH160", hash160(program), "OP_EQUAL"]),
                serialize([program]),
                True,
            )
            for program in (
                b"\x00\x14" + b"\x11" * 20,
                b"\x00\x20" + b"\x11" * 32,
                b"\x52\x02\x11\x22",
            )
        ],
        (serialize(["OP_HASH160", hash160(b"\x51"), "OP_EQUAL"]), b"\x01\x51", False),
        (
            serialize(["OP_HASH160", hash160(b"\x00\x14" + b"\x11" * 20), "OP_EQUAL"]),
            b"",
            False,
        ),
        (
            serialize(["OP_HASH160", hash160(b"\x00\x14" + b"\x11" * 20), "OP_EQUAL"]),
            b"\x4c\x16\x00\x14" + b"\x11" * 20,
            False,
        ),
        (
            serialize(["OP_HASH160", hash160(b"\x00\x14" + b"\x11" * 20), "OP_EQUAL"]),
            b"\x16\x00\x14" + b"\x22" * 20,
            False,
        ),
        (
            serialize(["OP_HASH160", hash160(b"\x00\x14" + b"\x11" * 20), "OP_EQUAL"]),
            b"\x17\x00\x14" + b"\x11" * 20,
            False,
        ),
    ],
)
def test_proof_of_funds_requires_funding_transactions_for_legacy_inputs(
    script_pub_key: bytes, script_sig: bytes, is_witness: bool
) -> None:
    """Witness inputs alone may omit their funding transaction."""
    spend = bip322.to_spend(b"pof input types", ScriptPubKey.p2pkh(WIF_PUB).script)
    funding = Tx(
        2,
        0,
        [TxIn(OutPoint("00" * 31 + "01", 0), b"", 0xFFFFFFFF)],
        [TxOut(1000, script_pub_key)],
    )
    psbt = Psbt.from_tx(
        bip322.to_sign(spend, extra_inputs=[TxIn(OutPoint(funding.id, 0))])
    )
    # The virtual first input may use a Witness UTXO for a legacy challenge.
    psbt.inputs[0].witness_utxo = spend.vout[0]
    psbt.inputs[1].witness_utxo = funding.vout[0]
    psbt.inputs[1].final_script_sig = script_sig
    if is_witness:
        assert bip322._psbt_prevouts(psbt) == [spend.vout[0], funding.vout[0]]
    else:
        with pytest.raises(BTClibValueError, match="input 1: missing non-witness utxo"):
            bip322._psbt_prevouts(psbt)
    psbt.inputs[1].non_witness_utxo = funding
    assert bip322._psbt_prevouts(psbt) == [spend.vout[0], funding.vout[0]]


def test_a_later_funding_transaction_does_not_justify_an_earlier_legacy_input() -> None:
    """The Non-Witness UTXO reuse exception applies only to preceding inputs."""
    spend = bip322.to_spend(b"pof order", ScriptPubKey.p2wpkh(WIF_PUB).script)
    funding = Tx(
        2,
        0,
        [TxIn(OutPoint("00" * 31 + "01", 0), b"", 0xFFFFFFFF)],
        [TxOut(1000, ScriptPubKey.p2pkh(WIF_PUB).script)] * 2,
    )
    psbt = Psbt.from_tx(
        bip322.to_sign(
            spend, extra_inputs=[TxIn(OutPoint(funding.id, i)) for i in range(2)]
        )
    )
    psbt.inputs[0].witness_utxo = spend.vout[0]
    psbt.inputs[1].witness_utxo = funding.vout[0]
    psbt.inputs[2].non_witness_utxo = funding
    with pytest.raises(BTClibValueError, match="input 1: missing non-witness utxo"):
        bip322._psbt_prevouts(psbt)


def test_proof_of_funds_reuses_an_earlier_non_witness_utxo() -> None:
    """BIP322's optimization: one funding transaction, many inputs of it.

    "the Non-Witness UTXO field may be omitted for any input that spends
    an output from the same transaction as an input earlier in the
    list", which `psbt.prevouts` does not do and this module has to.
    """
    funding = Tx(
        2,
        0,
        [TxIn(OutPoint("00" * 31 + "01", 0), b"", 0xFFFFFFFF)],
        [TxOut(1000, ScriptPubKey.from_address(p2pkh(WIF_PUB)).script)] * 2,
    )
    msg, addr = b"pof", _address(WIF, "p2wpkh")
    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    extra = [
        TxIn(OutPoint(funding.id, i), b"", 0xFFFFFFFF) for i in range(len(funding.vout))
    ]
    psbt = Psbt.from_tx(bip322.to_sign(spend, extra_inputs=extra))
    psbt.inputs[0].witness_utxo = spend.vout[0]
    # the first of the two inputs of `funding` carries it, the second not
    psbt.inputs[1].non_witness_utxo = funding

    outs = bip322._psbt_prevouts(psbt)
    assert outs[1] == outs[2] == funding.vout[0]

    psbt.inputs[1].non_witness_utxo = None
    with pytest.raises(BTClibValueError, match="no utxo for input 1"):
        bip322._psbt_prevouts(psbt)

    # the referenced transaction is there, but its vout is not: `vout <
    # len(prev_tx.vout)` weakened to `<=` needs the boundary itself,
    # weakened to `!=` needs one past it -- `<=` still refuses that one
    psbt.inputs[1].non_witness_utxo = funding
    for out_of_range in (len(funding.vout), len(funding.vout) + 1):
        psbt.inputs[1].output_index = out_of_range
        with pytest.raises(BTClibValueError, match="no utxo for input 1"):
            bip322._psbt_prevouts(psbt)

    # a witness utxo beside the transaction an earlier input carries,
    # which `Psbt.assert_valid` cannot compare: the transaction decides
    psbt.inputs[1].output_index = 0
    psbt.inputs[2].witness_utxo = funding.vout[1]
    assert bip322._psbt_prevouts(psbt)[2] == funding.vout[1]
    psbt.inputs[2].witness_utxo = TxOut(1, funding.vout[1].script_pub_key)
    with pytest.raises(BTClibValueError, match="input 2: mismatched witness utxo"):
        bip322._psbt_prevouts(psbt)
    psbt.inputs[2].witness_utxo = TxOut(1000, spend.vout[0].script_pub_key)
    with pytest.raises(BTClibValueError, match="input 2: mismatched witness utxo"):
        bip322._psbt_prevouts(psbt)


def _sign_with(msg: bytes, script_type: str, hash_type: int) -> tuple[str, bip322.Sig]:
    """Sign as `bip322.sign` does, with the hash type the caller names.

    `sign` writes SIGHASH_ALL, and SIGHASH_DEFAULT where taproot has it,
    so nothing in this library produces the signatures below: the rule
    they are here for is the verifier's, and a rule about what a
    verifier refuses needs something refusable to exist.
    """
    addr = _address(WIF, script_type)
    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    tx = bip322.to_sign(spend)
    q = b58.prv_key_data_from_wif(WIF).q

    if script_type == "p2tr":
        msg_hash = taproot_sig_hash(tx, 0, spend.vout, hash_type, 0, b"", b"")
        signature = ssa.sign_(msg_hash, output_prvkey(q)).serialize()
        if hash_type != DEFAULT:
            # BIP341's 65th byte, and the explicit zero it refuses is
            # what makes DEFAULT the absence of one rather than a value
            signature += hash_type.to_bytes(1, "big")
        return addr, bip322.Sig(Witness([signature]))

    msg_hash = from_tx(spend.vout, tx, 0, hash_type)
    signature = dsa.sign_(msg_hash, q).serialize() + hash_type.to_bytes(1, "big")
    pub_key = b58.prv_key_data_from_wif(WIF, compressed=True).pub.sec
    if script_type == "p2pkh":
        tx.vin[0].script_sig = serialize([signature, pub_key])
        return addr, bip322.Sig(tx)
    return addr, bip322.Sig(Witness([signature, pub_key]))


@pytest.mark.parametrize("script_type", ["p2pkh", "p2wpkh", "p2tr"])
@pytest.mark.parametrize(
    "hash_type",
    [NONE, SINGLE, ANYONECANPAY | ALL, ANYONECANPAY | NONE, ANYONECANPAY | SINGLE],
    ids=[
        "none",
        "single",
        "anyonecanpay-all",
        "anyonecanpay-none",
        "anyonecanpay-single",
    ],
)
def test_a_hash_type_that_is_not_sighash_all_is_refused(
    script_type: str, hash_type: int
) -> None:
    """BIP322's sixth required rule, over the three shapes that carry one.

    Each of these signatures verifies -- it was made for the hash type
    it declares -- so the refusal is the rule and not a check that
    happened to fail, and the message says which type it was. The three
    script types are the two places a hash type is read: the last byte
    of an ECDSA signature, wherever the input carries it, and the 65th
    of a BIP340 one.
    """
    msg = b"whatever the type says"
    addr, sig = _sign_with(msg, script_type, hash_type)
    with pytest.raises(BTClibValueError, match="BIP322 requires SIGHASH_ALL"):
        bip322.assert_as_valid(msg, addr, sig)
    assert not bip322.verify(msg, addr, sig)


def test_sighash_all_and_taproot_s_default_are_the_two_accepted() -> None:
    """The exemption the rule carries, and what it exempts.

    "unless the output type supports SIGHASH_DEFAULT, which then MAY be
    used alternatively": so the accepted set is two values and not one,
    and taproot is where both spellings exist -- the 64-byte signature
    BIP341 reads as SIGHASH_ALL, and the 65-byte one that says 0x01 out
    loud. Either is a valid signature here, and the pair is what a rule
    narrowed to one of them would break.
    """
    msg = b"the two spellings"
    for hash_type in (DEFAULT, ALL):
        addr, sig = _sign_with(msg, "p2tr", hash_type)
        assert bip322.verify(msg, addr, sig)
    for script_type in ("p2pkh", "p2wpkh"):
        addr, sig = _sign_with(msg, script_type, ALL)
        assert bip322.verify(msg, addr, sig)


@pytest.mark.parametrize(
    "hash_type", [ALL, ANYONECANPAY | ALL], ids=["all", "anyonecanpay-all"]
)
def test_proof_of_funds_refuses_anyonecanpay_on_a_further_input(
    hash_type: int,
) -> None:
    """Where the rule stops being a formality, and the reason it is one.

    The first input of a `to_sign` commits to the outpoint it spends
    whatever its hash type, and that outpoint is `to_spend`'s txid,
    which the message and the challenge script both enter; so the
    binding to the message survives there, and what a lax type drops is
    a commitment to an output that is always the OP_RETURN of nothing.

    A further input of a proof of funds has no such floor.
    ANYONECANPAY does not commit to the other inputs, so this very
    signature -- one byte from the one above it, which verifies -- would
    also satisfy the input inside the transaction that really spent that
    output: a proof of control over coins the prover need never have
    controlled.
    """
    msg, addr = b"and these are mine too", _address(WIF, "p2wpkh")
    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    funded = TxOut(1000, ScriptPubKey.from_address(addr))
    extra = TxIn(OutPoint(b"\x01" * 32, 0), b"", 0)
    tx = bip322.to_sign(spend, extra_inputs=[extra])
    prevouts = [spend.vout[0], funded]

    psbt = Psbt.from_tx(tx)
    pub_key = b58.prv_key_data_from_wif(WIF, compressed=True).pub.sec
    q = b58.prv_key_data_from_wif(WIF).q
    for i, one_type in enumerate((ALL, hash_type)):
        signature = dsa.sign_(from_tx(prevouts, tx, i, one_type), q).serialize()
        psbt.inputs[i].witness_utxo = prevouts[i]
        psbt.inputs[i].final_script_witness = Witness(
            [signature + one_type.to_bytes(1, "big"), pub_key]
        )

    sig = bip322.Sig(psbt)
    if hash_type == ALL:
        bip322.assert_as_valid(msg, addr, sig)
        return
    with pytest.raises(BTClibValueError, match="BIP322 requires SIGHASH_ALL"):
        bip322.assert_as_valid(msg, addr, sig)
    assert not bip322.verify(msg, addr, sig)


@pytest.mark.parametrize("hash_type", [ALL, NONE], ids=["all", "none"])
def test_a_broken_required_rule_answers_before_an_upgradeable_one(
    hash_type: int,
) -> None:
    """Invalid beats inconclusive, which is the order BIP322 asks in.

    The script here breaks one rule of each set: an OP_NOP reserved for
    a soft fork, which is upgradeable, and -- when the parametrization
    says so -- a hash type that is not SIGHASH_ALL, which is required.
    With both broken the answer is `BTClibValueError`: a signature that
    today's rules cannot judge is one thing, and one they judge and
    refuse is another.

    The NOP is what puts the hash type on the second run's report,
    because the first run never reaches the end of the script: it is
    the case for the second run collecting at all.
    """
    keys = b58.prv_key_data_from_wif(WIF, compressed=True).pub.sec
    witness_script = serialize([keys, "OP_CHECKSIGVERIFY", "OP_NOP4", "OP_1"])
    msg, addr = b"two rules at once", p2wsh(witness_script)

    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    tx = bip322.to_sign(spend)
    msg_hash = segwit_v0(witness_script, tx, 0, hash_type, 0)
    q = b58.prv_key_data_from_wif(WIF).q
    signature = dsa.sign_(msg_hash, q).serialize() + hash_type.to_bytes(1, "big")
    sig = bip322.Sig(Witness([signature, witness_script]))

    if hash_type == ALL:
        # the same spend with nothing else wrong with it: inconclusive,
        # and the assertion that the NOP is what the other case adds to
        with pytest.raises(InconclusiveError, match="upgradeable rule"):
            bip322.assert_as_valid(msg, addr, sig)
        return
    with pytest.raises(BTClibValueError, match="BIP322 requires SIGHASH_ALL"):
        bip322.assert_as_valid(msg, addr, sig)


@pytest.mark.parametrize("script_type", ["p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"])
@pytest.mark.parametrize("msg", [b"", b"Hello World", "öäüéàè 测试文本 😄".encode()])
def test_a_created_psbt_says_which_message_it_signs(
    script_type: str, msg: bytes
) -> None:
    """What the Creator writes, the Signer reads.

    The round trip of issue btclib-org/btclib#516.

    Through the wire form, which is the point of registering the field:
    a psbt that says what is being signed is only useful if it still
    says it after the trip to the device. The empty message goes through
    the same as the others -- absent and empty are two answers, and the
    field is what tells them apart.
    """
    addr = _address(WIF, script_type)
    psbt = bip322.to_sign_psbt(msg, addr)

    assert psbt.signed_message == msg
    assert bip322.signed_message(psbt) == msg
    assert bip322.assert_signed_message(psbt) == msg

    parsed = Psbt.b64decode(psbt.b64encode())
    assert parsed == psbt
    assert bip322.signed_message(parsed) == msg

    # and it is a `to_sign` of that very challenge, which is what makes
    # the message worth showing: the psbt signs the address it names
    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    assert psbt.tx.vin[0].prev_out == OutPoint(spend.id, 0)
    assert psbt.inputs[0].non_witness_utxo == spend


def test_a_psbt_that_signs_no_message() -> None:
    """The three answers a Signer gets, and the two that are the same one.

    No field is `None` and no exception: an ordinary psbt spending
    ordinary coins, which a device shows as the spend it is. A field the
    transaction does not bear out is `None` too, and *that* is the one
    worth an exception -- a device showing "signing message m" for a
    transaction that does not commit to m would be lying about it.
    """
    msg, addr = b"the challenge", _address(WIF, "p2wpkh")
    psbt = bip322.to_sign_psbt(msg, addr)

    plain = Psbt.from_tx(psbt.tx)
    assert plain.signed_message is None
    assert bip322.signed_message(plain) is None
    with pytest.raises(BTClibValueError, match="no signed message in the psbt"):
        bip322.assert_signed_message(plain)

    # the field alone is not the answer: this psbt spends the output of
    # a `to_spend` built from another message, so the message it claims
    # is one the transaction does not commit to
    lying = bip322.to_sign_psbt(msg, addr)
    lying.signed_message = b"another message entirely"
    assert bip322.signed_message(lying) is None
    with pytest.raises(BTClibValueError, match="does not spend to_spend"):
        bip322.assert_signed_message(lying)


def test_a_signed_message_psbt_is_a_to_sign_in_every_field() -> None:
    """Each of the five conditions, refused one at a time.

    The message is checked against what the psbt itself says the
    challenge is -- the script of the output its first input spends --
    so a psbt with no utxo for that input is a psbt with nothing to
    check the message against, and not one that passes.
    """
    msg, addr = b"five conditions", _address(WIF, "p2wpkh")

    no_utxo = bip322.to_sign_psbt(msg, addr)
    no_utxo.inputs[0].non_witness_utxo = None
    with pytest.raises(BTClibValueError, match="no utxo for the first input"):
        bip322.assert_signed_message(no_utxo)

    # the witness utxo answers it as well, which is the field a psbt of
    # a segwit challenge may carry instead
    witness_utxo = bip322.to_sign_psbt(msg, addr)
    spend = witness_utxo.inputs[0].non_witness_utxo
    assert spend is not None
    witness_utxo.inputs[0].non_witness_utxo = None
    witness_utxo.inputs[0].witness_utxo = spend.vout[0]
    assert bip322.assert_signed_message(witness_utxo) == msg

    # the outpoint is output 0 of to_spend, and the index is half of
    # that condition: `to_spend` has one output, so any other index is a
    # challenge that does not exist. Moved on the witness utxo, the
    # non-witness one having a vout for `assert_valid` to bound it by --
    # which is the same refusal one question earlier
    wrong_vout = deepcopy(witness_utxo)
    wrong_vout.inputs[0].output_index = 1
    with pytest.raises(BTClibValueError, match="does not spend to_spend"):
        bip322.assert_signed_message(wrong_vout)

    # and the output every to_sign has: exactly one, paying nothing to
    # an OP_RETURN
    for amount, script in ((0, b"\x6a\x51"), (1, b"\x6a")):
        wrong_output = bip322.to_sign_psbt(msg, addr)
        wrong_output.outputs[0].amount = amount
        wrong_output.outputs[0].script_pub_key = script
        with pytest.raises(BTClibValueError, match="not the OP_RETURN"):
            bip322.assert_signed_message(wrong_output)

    two_outputs = bip322.to_sign_psbt(msg, addr)
    two_outputs.outputs.append(deepcopy(two_outputs.outputs[0]))
    with pytest.raises(BTClibValueError, match="outputs in to_sign"):
        bip322.assert_signed_message(two_outputs)

    no_input = bip322.to_sign_psbt(msg, addr)
    no_input.inputs.clear()
    with pytest.raises(BTClibValueError, match="no input in to_sign"):
        bip322.assert_signed_message(no_input)


def test_a_created_psbt_is_signed_and_finalized_into_a_proof() -> None:
    """The flow the field is there for, end to end.

    A 2-of-2 p2wsh: the Creator writes the psbt and the message in it,
    the Signer reads the message rather than the spend, `psbt.sign` and
    `psbt.finalize` play their roles, and what comes out is the proof of
    funds `assert_as_valid` accepts. Which is the whole point of the
    coordination flow -- the psbt is how the two signatures meet, and
    the field is how the second signer knows what it is signing.
    """
    keys = [
        b58.prv_key_data_from_wif(wif, compressed=True).pub.sec
        for wif in (WIF, OTHER_WIF)
    ]
    witness_script = serialize(["OP_2", *keys, "OP_2", "OP_CHECKMULTISIG"])
    addr = p2wsh(witness_script)
    msg = b"two keys, one psbt"

    psbt = bip322.to_sign_psbt(msg, addr)
    assert bip322.signed_message(psbt) == msg

    spend = bip322.to_spend(msg, ScriptPubKey.from_address(addr).script)
    psbt.inputs[0].witness_utxo = spend.vout[0]
    psbt.inputs[0].witness_script = witness_script
    msg_hash = segwit_v0(witness_script, psbt.tx, 0, ALL, 0)
    for key, wif in zip(keys, (WIF, OTHER_WIF), strict=True):
        psbt.inputs[0].partial_sigs[key] = dsa_sign(msg_hash, wif)

    sig = bip322.Sig(finalize(psbt))
    assert sig.variant == bip322.PROOF_OF_FUNDS
    assert bip322.verify(msg, addr, sig.b64encode())


def _p2sh_checksig_proof(n_extra: int) -> tuple[bytes, str, bip322.Sig, int]:
    """Build a proof of funds each of whose inputs has a sigop cost of 796.

    Each redeem script is `OP_0 OP_IF` then 199 `OP_CHECKSIG` then
    `OP_ENDIF OP_1`: the checks sit in an unexecuted branch, so the
    script succeeds, and `sig_op_cost` still counts every one of them.
    `n_extra` is how many funding outputs the proof spends beside the
    virtual `to_spend`, so the transaction has `n_extra + 1` inputs.
    """
    # OP_0 OP_IF, 199 CHECKSIG, OP_ENDIF OP_1
    redeem = b"\x00\x63" + b"\xac" * 199 + b"\x68\x51"
    script_sig = b"\x4c" + bytes([len(redeem)]) + redeem
    spk = ScriptPubKey.p2sh(redeem)
    msg = b"m"
    spend = bip322.to_spend(msg, spk.script)
    coinbase = [TxIn(OutPoint("00" * 31 + "01", 0), b"", 0xFFFFFFFF)]
    funding = Tx(2, 0, coinbase, [TxOut(1000, spk.script)] * n_extra)
    extra = [TxIn(OutPoint(funding.id, i), b"", 0xFFFFFFFF) for i in range(n_extra)]
    psbt = Psbt.from_tx(bip322.to_sign(spend, extra_inputs=extra))
    psbt.inputs[0].witness_utxo = spend.vout[0]
    # both cases under test carry at least one funding input
    psbt.inputs[1].non_witness_utxo = funding
    for psbt_in in psbt.inputs:
        psbt_in.final_script_sig = script_sig
    tx = extract_tx(psbt, verify_scripts=False, max_fee_rate=None)
    prevouts = [spend.vout[0], *funding.vout]
    return msg, spk.address, bip322.Sig(psbt), sig_op_cost(prevouts, tx)


@pytest.mark.parametrize(
    "n_extra,expected_cost,over_limit",
    [
        # 100 inputs: under MAX_BLOCK_SIGOPS_COST
        (99, 79_600, False),
        # 104 inputs: the case of issue #502, over the block limit
        (103, 82_784, True),
    ],
    ids=["100-inputs", "104-inputs"],
)
def test_assert_as_valid_refuses_a_proof_over_the_block_sigop_limit(
    n_extra: int, expected_cost: int, over_limit: bool
) -> None:
    """BIP322 asks for consensus rules, which cap a block's sigop cost.

    The construction is yyforyongyu's against btcsuite/btcd#2521: P2SH
    inputs whose redeem scripts bury `OP_CHECKSIG` in an unexecuted branch.
    `verify_transaction` does not count them.
    """
    msg, addr, sig, cost = _p2sh_checksig_proof(n_extra)
    assert cost == expected_cost
    assert (cost > MAX_BLOCK_SIGOPS_COST) is over_limit
    if over_limit:
        with pytest.raises(BTClibValueError, match="over the block limit"):
            bip322.assert_as_valid(msg, addr, sig)
        assert not bip322.verify(msg, addr, sig)
        return
    bip322.assert_as_valid(msg, addr, sig)
    assert bip322.verify(msg, addr, sig)


@pytest.mark.parametrize("to_sign_cost", [79_996, 79_997], ids=["at", "over"])
def test_the_sigop_limit_counts_to_spend_too(to_sign_cost: int) -> None:
    """The limit is on `to_spend` and `to_sign` together, at its edge.

    A p2pkh `to_spend` costs 4, so a `to_sign` costing 79,996 is the
    last one accepted. Its further input is a p2wsh whose witness script
    is `OP_CHECKMULTISIG` and `OP_CHECKSIG`, which count 20 and 1 there.
    """
    spend = bip322.to_spend(b"m", ScriptPubKey.from_address(p2pkh(WIF_PUB)).script)
    tx = bip322.to_sign(spend, extra_inputs=[TxIn(OutPoint(b"\x01" * 32, 0), b"", 0)])
    witness_script = b"\xae" * (to_sign_cost // 20) + b"\xac" * (to_sign_cost % 20)
    tx.vin[1].script_witness = Witness([witness_script])
    prevouts = [spend.vout[0], TxOut(1000, ScriptPubKey.p2wsh(witness_script))]
    assert sig_op_cost(prevouts, tx) == to_sign_cost
    if to_sign_cost + 4 <= MAX_BLOCK_SIGOPS_COST:
        bip322._assert_sig_op_cost(spend, prevouts, tx)
        return
    with pytest.raises(BTClibValueError, match="over the block limit"):
        bip322._assert_sig_op_cost(spend, prevouts, tx)


def _p2tr_proof_of_weight(weight: int) -> tuple[str, Witness]:
    """Return a simple signature whose `to_sign` weighs exactly `weight`.

    As in issue #826, the tapscript is mostly 520-byte pushes each dropped,
    and ends in `OP_1`. Here `OP_NOP`s before the `OP_1` make up the exact
    weight. Tapscript sets no limit on a script's size, so its script is
    satisfied at any weight.
    """

    def proof(n_pushes: int, n_nops: int) -> tuple[str, Witness, int]:
        commands: ScriptList = [b"\x01" * 520, "OP_DROP"] * n_pushes
        commands += ["OP_NOP"] * n_nops + ["OP_1"]
        tree: TaprootScriptTree = [(0xC0, commands)]
        _, control = input_script_sig(WIF_PUB, tree, 0)
        addr = p2tr(output_pubkey(WIF_PUB, tree)[0])
        witness = Witness([serialize_tapscript(commands), control])
        spend = bip322.to_spend(b"", ScriptPubKey.from_address(addr).script)
        return addr, witness, bip322.to_sign(spend, witness=witness).weight

    # each push and its drop are 524 octets of witness, and weigh as many
    n_pushes = (weight - proof(1, 0)[2]) // 524
    addr, witness, light = proof(n_pushes, 0)
    addr, witness, actual = proof(n_pushes, weight - light)
    assert actual == weight
    return addr, witness


@pytest.mark.parametrize(
    "weight", [MAX_BLOCK_WEIGHT, MAX_BLOCK_WEIGHT + 1], ids=["at", "over"]
)
def test_a_to_sign_over_max_block_weight_is_invalid(weight: int) -> None:
    """BIP322 asks for consensus rules, which cap a block's weight (issue #826).

    The text bound of `bip322._MAX_PAYLOAD_SIZES` does not refuse either
    signature: each witness is shorter than it.
    """
    addr, witness = _p2tr_proof_of_weight(weight)
    sig = bip322.Sig(witness)
    assert len(witness.serialize()) < MAX_BLOCK_WEIGHT
    if weight <= MAX_BLOCK_WEIGHT:
        bip322.assert_as_valid(b"", addr, sig)
        assert bip322.verify(b"", addr, sig.b64encode())
        return
    match = f"^to_sign weight {weight}: over the block limit of {MAX_BLOCK_WEIGHT}$"
    with pytest.raises(BTClibValueError, match=match) as refused:
        bip322.assert_as_valid(b"", addr, sig)
    assert not isinstance(refused.value, InconclusiveError)
    assert not bip322.verify(b"", addr, sig.b64encode())


# The tests below rebuild consensus-invalid signatures from
# rust-bitcoin/bip322#89, read at its head `27f33fa69b` in `src/lib.rs`.
# Each docstring names the test there.


@pytest.mark.parametrize("opcode", ["OP_CHECKSEQUENCEVERIFY", "OP_CHECKLOCKTIMEVERIFY"])
def test_a_naked_zero_timelock_script_is_invalid(opcode: str) -> None:
    """`OP_0` then a timelock opcode is satisfied by no signature.

    `naked_zero_timelock_scripts_are_invalid`: the script alone, as the
    witness script of a p2wsh at version 0 and 2, and as the redeem
    script of a p2sh. `OP_CHECKSEQUENCEVERIFY` fails at version 0, which
    the p2sh `to_sign` also has; everywhere else the zero is left on the
    stack as a false result. Both are invalid rather than inconclusive.
    """

    def reason(version: int) -> str:
        if opcode == "OP_CHECKSEQUENCEVERIFY" and version == 0:
            return "transaction version 0 < 2"
        return "false top stack element"

    msg = b"foo"
    script = serialize(["OP_0", opcode])
    addr = p2wsh(script)
    for version in (0, 2):
        _, tx = _to_sign_of(msg, addr, witness=Witness([script]), version=version)
        with pytest.raises(ScriptError, match=reason(version)):
            bip322.assert_as_valid(msg, addr, bip322.Sig(tx))

    addr = ScriptPubKey.p2sh(script).address
    _, tx = _to_sign_of(msg, addr, script_sig=serialize([script]))
    with pytest.raises(ScriptError, match=reason(0)):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))


def test_a_witness_on_a_legacy_p2sh_input_is_invalid() -> None:
    """A 2-of-2 p2sh signature stops verifying once a witness is added.

    `legacy_and_nested_spends_enforce_consensus_structure`, its first
    half: consensus refuses a witness on an input that is not segwit.
    """
    keys = [b58.prv_key_data_from_wif(wif).pub.sec for wif in (WIF, OTHER_WIF)]
    redeem_script = serialize(["OP_2", *keys, "OP_2", "OP_CHECKMULTISIG"])
    msg, addr = b"foo", ScriptPubKey.p2sh(redeem_script).address
    _, tx = _to_sign_of(msg, addr)
    msg_hash = legacy(redeem_script, tx, 0, ALL)
    signatures = [dsa_sign(msg_hash, wif) for wif in (WIF, OTHER_WIF)]
    tx.vin[0].script_sig = serialize([b"", *signatures, redeem_script])
    bip322.assert_as_valid(msg, addr, bip322.Sig(tx))

    tx.vin[0].script_witness = Witness([b"\x01"])
    with pytest.raises(ScriptError, match="witness for a non-segwit input"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))


@pytest.mark.parametrize("n_keys", [15, 16], ids=["under-520", "over-520"])
def test_a_p2sh_redeem_script_over_520_bytes_is_invalid(n_keys: int) -> None:
    """A 1-of-n p2sh multisig verifies until its redeem script passes 520 bytes.

    `oversized_bare_p2sh_redeem_script_is_invalid` repeats one key 16
    times; 15 is the control under the limit. Consensus caps a push at
    520 bytes, and the redeem script is a push in the script_sig.
    """
    key = b58.prv_key_data_from_wif(WIF).pub.sec
    redeem_script = serialize(
        ["OP_1", *[key] * n_keys, f"OP_{n_keys}", "OP_CHECKMULTISIG"]
    )
    # ScriptPubKey.p2sh refuses a redeem script over the limit
    msg = b"foo"
    addr = address(serialize(["OP_HASH160", hash160(redeem_script), "OP_EQUAL"]))
    _, tx = _to_sign_of(msg, addr)
    signature = dsa_sign(legacy(redeem_script, tx, 0, ALL), WIF)
    tx.vin[0].script_sig = serialize([b"", signature, redeem_script])
    if len(redeem_script) <= 520:
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))
        return
    with pytest.raises(ScriptError, match="pushdata longer than 520 bytes"):
        bip322.assert_as_valid(msg, addr, bip322.Sig(tx))


def test_a_p2sh_p2wpkh_signature_without_its_script_sig_is_invalid() -> None:
    """A nested segwit signature with its script_sig emptied is refused.

    `legacy_and_nested_spends_enforce_consensus_structure`, its second
    half: the p2sh output needs the witness program pushed in the
    script_sig, and an empty one leaves `OP_HASH160` nothing to hash.
    """
    msg, addr = b"foo", _address(WIF, "p2sh-p2wpkh")
    sig = bip322.sign(msg, b58.prv_key_data_from_wif(WIF), addr)
    bip322.assert_as_valid(msg, addr, sig)

    assert isinstance(sig.payload, Tx)
    sig.payload.vin[0].script_sig = b""
    with pytest.raises(ScriptError, match="stack underflow"):
        bip322.assert_as_valid(msg, addr, sig)
