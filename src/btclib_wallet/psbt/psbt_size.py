# Copyright (c) The btclib developers
# Distributed under the MIT software license, see the accompanying
# LICENSE file or https://opensource.org/license/mit for the full text.

"""How large the inputs of a Psbt will be once they are signed.

`Tx.size`, `Tx.vsize` and `Tx.weight` are read off a serialization, so
all three need the signatures a `Psbt` does not have yet. What a psbt
does have is, per input, the output being spent and the scripts that
unlock it, and those say how many bytes the missing signatures will
take -- which is what a fee has to be computed from, before there is
anything to sign.

Two rules are what make the answer honest rather than merely available.

**A signature is 72 bytes**, the sig_hash byte that follows it in the
script included. A DER signature is `30 <len> 02 <r len> r 02 <s len> s`,
so 71 bytes when the 32-byte `r` needs the leading zero its high bit
calls for and 70 when it does not: with the sig_hash byte, 72 or 71. Low
s is exactly the rule that keeps `s` from ever needing that zero, which
is why 72 is the largest and not merely the likeliest. Assuming the
shorter form would underpay the intended fee rate one transaction in
two, so the worst case is what is assumed here and every estimate is an
upper bound.

**An input whose type cannot be read raises.** The utxo, the redeem
script, the witness script and the derivation data are what the type is
read from, and an input that carries too little of them has no estimate:
guessing costs bytes in one direction only, and a fee computed from a
guess is a transaction that does not relay.

A caller who does not have to guess says so, with a `SolutionSizer`.
`miniscript_sizer` is one for an input whose witness script is a BIP379
miniscript, or whose taproot leaves all are, and `satisfaction_sizer`
one for an input whose signers are known. Two inputs are refused above
not for want of data but for want of knowledge nobody but the caller has
-- a script of no standard type, and a taproot script path, where which
leaf will be spent is not in the psbt -- and a sizer is asked exactly
there, never in place of an answer this file can work out. A bare
pay-to-anchor output is the one script of no standard type whose spend
is known: Bitcoin Core accepts an empty witness for it, so it answers
`(0, [])` here and is never asked of a sizer. A p2sh-wrapped anchor is
still refused: Core accepts the empty spend for a bare anchor only
(src/script/interpreter.cpp:2000-2001 at bitcoin/bitcoin@f0de87f040). What it
returns is the whole of what the input will push, the witness script of
a p2wsh and the control block of a taproot leaf included: a caller who
knows the solution holds those too, and one rule with no exceptions is
what keeps the two sides from each appending the other's element.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import cast

from bip32_descriptors.descriptors import miniscript
from btclib.alias import Command, Octets
from btclib.exceptions import BTClibTypeError, BTClibValueError
from btclib.hashes import hash160
from btclib.script import p2ms_m_and_keys_var, serialize, type_and_payload
from btclib.script.engine import PAY_TO_ANCHOR
from btclib.script.witness import Witness
from btclib.tx import TxIn
from btclib.utils import assert_type, bytes_from_octets, is_octets

from btclib_wallet._refusal import _quoted
from btclib_wallet.psbt.psbt_in import PsbtIn

__all__ = [
    "COMPRESSED_PUB_KEY_SIZE",
    "SCHNORR_SIG_SIZE",
    "SIG_SIZE",
    "SolutionSizer",
    "estimated_input_sizes",
    "miniscript_sizer",
    "satisfaction_sizer",
]

# what an input will push, by the caller who knows: the size of every
# element of the witness stack, or of every push of a legacy script_sig,
# and None for an input this caller cannot answer for either
SolutionSizer = Callable[[PsbtIn, TxIn], "list[int] | None"]

# a DER signature and its sig_hash byte, at the largest a low-s signature
# can be; see the module docstring, which is where the assumption is
# stated because it is the one number a caller has to know about
SIG_SIZE = 72

# a BIP340 signature, to which a sig_hash byte is appended only when the
# sig_hash type is not the default one
SCHNORR_SIG_SIZE = 64

# a SEC compressed point
COMPRESSED_PUB_KEY_SIZE = 33

# a BIP340 public key, the x coordinate alone
_X_ONLY_SIZE = 32

# BIP342's leaf version, the only one whose scripts are tapscripts
_TAPSCRIPT_LEAF_VERSION = 0xC0


def _script_pub_key(psbt_in: PsbtIn, tx_in: TxIn) -> bytes:
    """Return the script_pub_key of the output the input spends.

    Not `psbt._signable_payload`, which answers a neighbouring question
    and a different one: it returns the payload a Signer has to check a
    script against, and refuses a witness utxo that is not a segwit
    output. Here every type is an answer, and the whole script is what
    the type is read from.

    Where the input carries both utxo fields the non-witness one is read,
    as `psbt._prev_out` reads it, the outpoint vouching for it and for
    nothing else. It is checked against that outpoint here and the
    witness utxo against it, as `Psbt.assert_valid` checks them: the pair
    reaches this public function from the caller, and nothing need have
    asked `assert_valid` about it first.
    """
    non_witness_utxo = psbt_in.non_witness_utxo
    witness_utxo = psbt_in.witness_utxo
    if non_witness_utxo is None:
        if witness_utxo is None:
            raise BTClibValueError("no utxo")
        return witness_utxo.script_pub_key.script

    prev_out = tx_in.prev_out
    if non_witness_utxo.id != prev_out.tx_id:
        raise BTClibValueError("mismatched non-witness utxo / outpoint tx_id")
    if prev_out.vout >= len(non_witness_utxo.vout):
        raise BTClibValueError("outpoint vout out of range for the non-witness utxo")
    spent = non_witness_utxo.vout[prev_out.vout]
    if witness_utxo is not None and (
        witness_utxo.value != spent.value
        or witness_utxo.script_pub_key.script != spent.script_pub_key.script
    ):
        raise BTClibValueError("mismatched witness utxo / non-witness utxo output")
    return spent.script_pub_key.script


def _pub_key_size(psbt_in: PsbtIn, payload: bytes) -> int:
    """Return the size of the pub key a p2pkh input will push.

    Compressed unless the derivation data says otherwise. A p2pkh script
    commits to the hash160 of a key and not to its length, so the psbt is
    the only thing that can tell the two apart, and an uncompressed key
    is 32 bytes more: assuming compressed for an input that carries the
    key would be assuming low, which is what this file is against.
    """
    return next(
        (
            len(pub_key)
            for pub_key in psbt_in.hd_key_paths
            if hash160(pub_key) == payload
        ),
        COMPRESSED_PUB_KEY_SIZE,
    )


def _solution_sizes(
    script_type: str, payload: bytes, psbt_in: PsbtIn
) -> list[int] | None:
    """Return the size of each element that will satisfy the script.

    In the order the elements go on the stack, so this is the witness
    stack of a segwit input and the pushes of a legacy script_sig, one
    list because it is one list of signatures either way.

    None for a type this file has no answer for, which is the word a
    `SolutionSizer` uses for the same thing: the caller of both tells
    "no answer" from an answer by looking at what came back, and a
    second spelling of it -- a raise, a set of the types answered for,
    a caller catching what it does not want -- would be one more thing
    to keep in agreement with the branches below.
    """
    if script_type == "p2pkh":
        return [SIG_SIZE, _pub_key_size(psbt_in, payload)]

    if script_type == "p2pk":
        # the pub key is in the script being spent, so only a signature
        # is pushed
        return [SIG_SIZE]

    if script_type == "p2wpkh":
        # no _pub_key_size: BIP143 refuses an uncompressed key in a
        # witness v0 program, so there is nothing to look up
        return [SIG_SIZE, COMPRESSED_PUB_KEY_SIZE]

    if script_type == "p2ms":
        # type_and_payload vetted the shape with this same parse, so it
        # cannot raise. It reads a threshold written as OP_1..OP_16 or as
        # a one-byte push from 17 up. The payload lacks the final
        # OP_CHECKMULTISIG (0xae), which the parse wants back.
        # The leading zero-size element is the one CHECKMULTISIG pops and
        # does not use (BIP147)
        m, _ = p2ms_m_and_keys_var(payload + b"\xae")
        return [0, *[SIG_SIZE] * m]

    return None


def _asked(
    sizer: SolutionSizer | None,
    psbt_in: PsbtIn,
    tx_in: TxIn,
    err_msg: str,
) -> list[int]:
    """Return what the sizer says the input pushes, or raise what it cannot.

    The one place a sizer is consulted, so the rule that it answers only
    where this file cannot is this function existing rather than a
    condition repeated at each site. A sizer answering None is a caller
    saying "not this input either", which is the refusal that was there
    before it was asked.
    """
    sizes = sizer(psbt_in, tx_in) if sizer else None
    if sizes is None:
        raise BTClibValueError(err_msg)
    return sizes


def _taproot_sig_size(psbt_in: PsbtIn) -> int:
    """Return the size of the BIP341 key path signature.

    64 bytes, or 65 when the input asks for a sig_hash type other than
    the default one: that type is the byte appended to the signature, and
    SIGHASH_DEFAULT is the absence of it.
    """
    return SCHNORR_SIG_SIZE + (1 if psbt_in.sig_hash_type else 0)


def _p2wsh_witness_sizes(
    psbt_in: PsbtIn,
    tx_in: TxIn,
    sizer: SolutionSizer | None,
) -> list[int]:
    """Return the witness stack of a p2wsh input, asking where it cannot."""
    witness_script = psbt_in.witness_script
    if not witness_script:
        raise BTClibValueError("no witness script")
    inner_type, inner_payload = type_and_payload(witness_script)
    sizes = _solution_sizes(inner_type, inner_payload, psbt_in)
    if sizes is None:
        err_msg = f"no estimate for a script of type {_quoted(inner_type)}"
        return _asked(sizer, psbt_in, tx_in, err_msg)
    return [*sizes, len(witness_script)]


def _taproot_witness_sizes(
    psbt_in: PsbtIn,
    tx_in: TxIn,
    sizer: SolutionSizer | None,
) -> list[int]:
    """Return the witness stack of a taproot input, asking for a script path.

    A script path witness is the script's own inputs, the leaf script and
    the control block, and which leaf will be spent is not something the
    psbt says: an input carrying three of them has three different
    answers and no way to choose. A caller that has chosen answers all
    three.
    """
    if psbt_in.taproot_leaf_scripts:
        err_msg = "no estimate for a taproot script path"
        return _asked(sizer, psbt_in, tx_in, err_msg)
    return [_taproot_sig_size(psbt_in)]


def _witness_unknown_sizes(
    script_pub_key: bytes,
    wrapper: list[Command],
    psbt_in: PsbtIn,
    tx_in: TxIn,
    sizer: SolutionSizer | None,
) -> tuple[int, list[int]]:
    """Return the sizes of a witness program of no known rule.

    A bare pay-to-anchor output spends empty: Bitcoin Core accepts an
    empty witness for it and nothing else, so the script_sig is the
    wrapper alone and the witness stack is empty, with no sizer asked.
    A p2sh-wrapped anchor is still refused: its script_pub_key is the
    p2sh script, so the bare-anchor branch never answers it, and the
    sizer is asked instead, which is the refusal where it answers None.
    """
    if script_pub_key == PAY_TO_ANCHOR:
        return len(serialize(wrapper)), []
    err_msg = f"no estimate for a script of type {_quoted('witness_unknown')}"
    return len(serialize(wrapper)), _asked(sizer, psbt_in, tx_in, err_msg)


def _assert_input_types(psbt_in: PsbtIn, tx_in: TxIn) -> None:
    """Refuse either object before a field is read off it.

    Both are read for their fields, so a value of another type is an
    AttributeError about a field name rather than a refusal. Every
    `SolutionSizer` takes the same pair and owes its callers the same
    check, so the sizers below ask this one.
    """
    assert_type(psbt_in, PsbtIn, "psbt_in")
    assert_type(tx_in, TxIn, "tx_in")


def _assert_arguments(
    psbt_in: PsbtIn, tx_in: TxIn, sizer: SolutionSizer | None
) -> None:
    """Refuse an argument of the wrong type before any field is read.

    The sizer is asked for here and not where it is consulted, which is a
    single branch: one of no callable type went unnoticed for every input
    `estimated_input_sizes` answers for on its own.
    """
    _assert_input_types(psbt_in, tx_in)
    if sizer is not None and not callable(sizer):
        err_msg = f"invalid sizer type: {type(sizer).__name__}"  # type: ignore[unreachable]
        raise BTClibTypeError(err_msg)


def estimated_input_sizes(
    psbt_in: PsbtIn,
    tx_in: TxIn,
    *,
    sizer: SolutionSizer | None = None,
) -> tuple[int, list[int]]:
    """Return the script_sig size and the witness stack of a signed input.

    The second element is the size of each element the witness stack will
    hold, and not the size of its serialization: the count and the length
    prefixes are the transaction's layout, which `Tx.serialize` is the
    one place that knows.

    A signature is assumed to be 72 bytes; an input whose type cannot be
    read raises, unless `sizer` answers for it. A bare pay-to-anchor
    input answers `(0, [])`: its spend is empty. All three rules, and why,
    are in the module docstring.
    """
    _assert_arguments(psbt_in, tx_in, sizer)

    if psbt_in.final_script_sig or psbt_in.final_script_witness:
        # nothing to estimate: a Finalizer has been here, and what it
        # produced is what the transaction will carry
        return len(psbt_in.final_script_sig), [
            len(element) for element in psbt_in.final_script_witness.stack
        ]

    script_pub_key = _script_pub_key(psbt_in, tx_in)
    script_type, payload = type_and_payload(script_pub_key)

    redeem_script = b""
    if script_type == "p2sh":
        redeem_script = psbt_in.redeem_script
        if not redeem_script:
            raise BTClibValueError("no redeem script")
        # what is spent is the redeem script; the script_pub_key is the
        # hash160 that names it, and _assert_input_signable is where the
        # two are checked against each other
        script_type, payload = type_and_payload(redeem_script)
        if script_type == "p2tr":
            # BIP341 leaves a p2sh-wrapped version 1 program unencumbered,
            # so it is no taproot output but a witness program of no known
            # rule, as psbt.py's `_spends_unknown_witness_program` reads it
            script_type = "witness_unknown"

    # the push of the redeem script ends the script_sig of a wrapped
    # input, and is the whole of it when what is wrapped is segwit
    wrapper: list[Command] = [redeem_script] if redeem_script else []

    if script_type == "p2wsh":
        return len(serialize(wrapper)), _p2wsh_witness_sizes(psbt_in, tx_in, sizer)

    if script_type == "p2tr":
        return len(serialize(wrapper)), _taproot_witness_sizes(psbt_in, tx_in, sizer)

    if script_type == "witness_unknown":
        return _witness_unknown_sizes(script_pub_key, wrapper, psbt_in, tx_in, sizer)

    sizes = _solution_sizes(script_type, payload, psbt_in)
    if sizes is None:
        err_msg = f"no estimate for a script of type {_quoted(script_type)}"
        sizes = _asked(sizer, psbt_in, tx_in, err_msg)

    if script_type == "p2wpkh":
        return len(serialize(wrapper)), sizes

    # a legacy script takes the whole of what unlocks it in the script_sig
    # the pushes are measured rather than counted: how a push is written
    # -- a one-byte length below 76, OP_PUSHDATA1 above it -- is
    # script.serialize's rule, and a second implementation of it here is
    # one that can disagree with the transaction actually built
    commands: list[Command] = [b"\x00" * size for size in sizes]
    return len(serialize(commands + wrapper)), []


def _spends_taproot(psbt_in: PsbtIn, tx_in: TxIn) -> bool:
    """Whether the input spends a taproot output, as its utxo says.

    False for an input with no utxo, or a utxo the outpoint refuses:
    `estimated_input_sizes` refuses either before it asks a sizer. A
    p2sh-wrapped version 1 program is no taproot output (BIP341).
    """
    try:
        script = _script_pub_key(psbt_in, tx_in)
    except BTClibValueError:
        return False
    return type_and_payload(script)[0] == "p2tr"


def _witness_size(sizes: list[int]) -> int:
    """Return the bytes a witness stack of elements of these sizes takes."""
    return len(Witness([bytes(size) for size in sizes]).serialize())


def _tapscript_leaves(
    psbt_in: PsbtIn, keys: Iterable[bytes]
) -> list[tuple[bytes, bytes, miniscript.Miniscript]] | None:
    """Return each leaf's script, control block and miniscript, or None.

    None where any leaf is not a tapscript miniscript: a leaf at a leaf
    version other than BIP342's, or a script no miniscript reads. A
    ``pk_h()`` is read with the keys of `taproot_hd_key_paths` and `keys`,
    all x-only.
    """
    known = (*psbt_in.taproot_hd_key_paths, *keys)
    key_hashes: dict[Octets, Octets] = {hash160(key): key for key in known}
    leaves = []
    for control_block, (script, version) in psbt_in.taproot_leaf_scripts.items():
        if version != _TAPSCRIPT_LEAF_VERSION:
            return None
        try:
            node = miniscript.from_script(script, miniscript.TAPSCRIPT, key_hashes)
        # not a miniscript: a leaf this file cannot size
        except BTClibValueError:
            return None
        leaves.append((script, control_block, node))
    return leaves


def _largest_taproot_spend(psbt_in: PsbtIn) -> list[int] | None:
    """Return `miniscript_sizer`'s answer for a taproot input."""
    leaves = _tapscript_leaves(psbt_in, ())
    if leaves is None:
        return None
    spends = [[_taproot_sig_size(psbt_in)]]
    for script, control_block, node in leaves:
        stack = node.max_witness_stack
        if stack is None:
            return None
        spends.append([*stack, len(script), len(control_block)])
    return max(spends, key=_witness_size)


def _spend_context(psbt_in: PsbtIn, tx_in: TxIn) -> miniscript.SpendContext:
    """Return what a satisfaction reads beside its signatures.

    The input's preimages, and the sequence of the input being sized:
    `satisfaction_sizer`'s docstring says why no lock time.
    """
    return miniscript.SpendContext(
        sha256_preimages=psbt_in.sha256_preimages,
        hash256_preimages=psbt_in.hash256_preimages,
        ripemd160_preimages=psbt_in.ripemd160_preimages,
        hash160_preimages=psbt_in.hash160_preimages,
        sequence=tx_in.sequence,
    )


def _satisfied_taproot_spend(
    psbt_in: PsbtIn, tx_in: TxIn, keys: tuple[bytes, ...]
) -> list[int] | None:
    """Return `satisfaction_sizer`'s answer for a taproot input."""
    # a key in SEC bytes, compressed or not, or x-only, the bytes a
    # tapscript holds
    x_only = {
        key if len(key) == _X_ONLY_SIZE else key[1 : 1 + _X_ONLY_SIZE] for key in keys
    }
    sig_size = _taproot_sig_size(psbt_in)
    if psbt_in.taproot_internal_key in x_only:
        return [sig_size]
    leaves = _tapscript_leaves(psbt_in, x_only)
    if leaves is None:
        return None
    signatures = dict.fromkeys(x_only, bytes(sig_size))
    spend = _spend_context(psbt_in, tx_in)
    spends = []
    for script, control_block, node in leaves:
        try:
            stack = node.satisfy(cast("Mapping[Octets, Octets]", signatures), spend)
        # these keys satisfy no branch of this leaf, or a malleable one only
        except BTClibValueError:
            continue
        sizes = [*(len(item) for item in stack), len(script), len(control_block)]
        spends.append((sizes, node.is_within_resource_limits))
    if not spends:
        return None
    sizes, within_limits = min(spends, key=lambda spend: _witness_size(spend[0]))
    if within_limits:
        return sizes
    return max((sizes for sizes, _ in spends), key=_witness_size)


def miniscript_sizer(psbt_in: PsbtIn, tx_in: TxIn) -> list[int] | None:
    """Size the spend of a psbt input whose script is a miniscript.

    A `SolutionSizer`, which is what `estimated_input_sizes` takes for the
    inputs whose spend it cannot read. A caller passes it::

        script_sig, witness = estimated_input_sizes(
            psbt_in, tx_in, sizer=miniscript_sizer
        )

    The witness of a p2wsh spend is the satisfaction and then the witness
    script, so that is the list: `Miniscript.max_witness_stack` and the
    script's own length. It needs no signature and no preimage, an estimate
    being made before either exists -- the size of a signature is the
    context's, and BIP379 fixes a preimage at 32 bytes.

    A taproot input is sized as the largest of its spends: the key path,
    and each leaf of `taproot_leaf_scripts` read as a tapscript miniscript,
    its `max_witness_stack`, its script and its control block. Which path
    a spend takes is the signer's to choose, so the largest is the one a
    fee cannot fall short of.

    None where the input is not this sizer's business: no taproot output
    and no witness script, a script or a leaf that is no miniscript, or a
    script or a leaf no witness can satisfy. The caller then answers as it
    did before: a refusal, for a taproot input even where another of its
    paths spends it.
    """
    _assert_input_types(psbt_in, tx_in)
    if _spends_taproot(psbt_in, tx_in):
        return _largest_taproot_spend(psbt_in)
    if not psbt_in.witness_script:
        return None
    known = (*psbt_in.partial_sigs, *psbt_in.hd_key_paths)
    try:
        node = miniscript.from_script(
            psbt_in.witness_script,
            miniscript.P2WSH,
            {hash160(key): key for key in known},
        )
    # not a miniscript, which is the answer "not mine" and not an error
    except BTClibValueError:
        return None
    stack = node.max_witness_stack
    return None if stack is None else [*stack, len(psbt_in.witness_script)]


def satisfaction_sizer(keys: Iterable[Octets]) -> SolutionSizer:
    """Return a `SolutionSizer` for the satisfaction these keys will build.

    `miniscript_sizer` answers "how large could this get", every branch
    open and every signature assumed -- right where a caller does not yet
    know which branch a spend will take, and an overpay where it does. A
    quorum with a timelocked recovery quorum behind the same address is
    exactly that second caller: which of the two a transaction takes is
    decided before anything is estimated, the recovery spend being a
    separate operation with its own inputs and its own signatures.

    `Miniscript.satisfy` already answers the narrower question -- given
    which keys will sign, which branch and how large -- so this is that
    answer as a `SolutionSizer`, beside `miniscript_sizer` and not a mode
    of it::

        witness = estimated_input_sizes(
            psbt_in, tx_in, sizer=satisfaction_sizer(recovery_keys)
        )

    `satisfy` never checks a signature against anything, so a filler one of
    `SIG_SIZE` bytes for each key does exactly what a real one would for
    sizing, and none of them has to exist yet, any more than the ones
    `miniscript_sizer` assumes do. The preimages are the psbt input's own,
    and the sequence is the input being sized, so an ``older()`` branch is
    measured against what this spend actually carries. An ``after()`` branch
    is not, `locktime` being the transaction's and not this call's to read
    -- it is answered as unmet, and a script whose only open branch needs
    one refuses rather than guesses.

    A taproot input is spent by its key path where the internal key is one
    of `keys`, since `finalize` prefers the key path, and otherwise by the
    smallest witness of the leaves `keys` satisfy, each read as a
    tapscript miniscript: the satisfaction, the script and the control
    block. Where that leaf is past its resource limits, the script engine
    may refuse it, so the largest leaf they satisfy is answered instead.
    A key is given in SEC bytes, compressed or not, or x-only, and a
    signature is the 64 bytes BIP340 gives it, and the sig_hash byte
    where the input asks for a type other than the default one.

    None for that refusal and the ones `miniscript_sizer` already answers
    with: no taproot output and no witness script, or a witness script
    that is no miniscript. For a taproot input whose internal key is not
    one of `keys`, None too where a leaf is no miniscript, or where `keys`
    satisfy no leaf. A caller then falls back exactly as it would for any
    other sizer answering "not mine".
    """
    # an Octets is itself iterable, so `Iterable[Octets]` accepts one as
    # far as the annotation goes: one key handed where the list was meant
    # is as many keys as it has octets, and each of them invalid
    if is_octets(keys):
        raise BTClibTypeError(f"invalid keys type: {type(keys).__name__}")
    if not isinstance(keys, Iterable):
        raise BTClibTypeError(f"invalid keys type: {type(keys).__name__}")
    signer_keys = tuple(bytes_from_octets(key) for key in keys)

    def sizer(psbt_in: PsbtIn, tx_in: TxIn) -> list[int] | None:
        _assert_input_types(psbt_in, tx_in)
        if _spends_taproot(psbt_in, tx_in):
            return _satisfied_taproot_spend(psbt_in, tx_in, signer_keys)
        if not psbt_in.witness_script:
            return None
        known = (*psbt_in.partial_sigs, *psbt_in.hd_key_paths, *signer_keys)
        try:
            node = miniscript.from_script(
                psbt_in.witness_script,
                miniscript.P2WSH,
                {hash160(key): key for key in known},
            )
        # not a miniscript, which is the answer "not mine" and not an error
        except BTClibValueError:
            return None
        signatures = dict.fromkeys(signer_keys, bytes(SIG_SIZE))
        spend = _spend_context(psbt_in, tx_in)
        try:
            stack = node.satisfy(cast("Mapping[Octets, Octets]", signatures), spend)
        # these keys build no satisfaction, or only a malleable one
        except BTClibValueError:
            return None
        return [*(len(element) for element in stack), len(psbt_in.witness_script)]

    return sizer
