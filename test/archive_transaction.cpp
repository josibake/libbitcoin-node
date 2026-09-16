/**
 * Copyright (c) 2011-2026 libbitcoin developers
 *
 * This file is part of libbitcoin.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#include "test.hpp"

#include <array>

BOOST_AUTO_TEST_SUITE(archive_transaction_tests)

using namespace system;
using namespace system::chain;

class archive_fixture
  : public test::directory_setup_fixture
{
public:
    DELETE_COPY_MOVE(archive_fixture);

    archive_fixture()
      : settings_(settings()), store_(settings_), query_(store_),
        genesis_(system::settings{ selection::mainnet }.genesis_block)
    {
        const auto ec = store_.create([](auto, auto) {});
        BOOST_REQUIRE_MESSAGE(!ec, ec.message());
        BOOST_REQUIRE(query_.initialize(genesis_));
    }

    ~archive_fixture()
    {
        const auto ec = store_.close([](auto, auto) {});
        BOOST_WARN_MESSAGE(!ec, ec.message());
    }

    static database::settings settings()
    {
        database::settings out{};
        out.path = TEST_DIRECTORY;
        return out;
    }

    chain::transaction transaction(bool resolved=true) const
    {
        const auto& parent =
            genesis_.transactions_ptr()->front()->outputs_ptr()->front();
        const auto parent_hash = resolved ?
            genesis_.transactions_ptr()->front()->hash(false) :
            hash_digest{ 0x24_u8 };
        chain::transaction out
        {
            2u,
            chain::inputs
            {
                chain::input
                {
                    chain::point{ parent_hash, 0u },
                    chain::script{ base16_chunk("51"), false },
                    chain::witness{ data_stack{ { 0x01_u8 },
                        { taproot_annex_prefix, 0xaa_u8 } } },
                    0xfffffffe
                },
                chain::input
                {
                    chain::point{ parent_hash, 0u },
                    chain::script{ base16_chunk("52"), false },
                    chain::witness{ data_stack{ { 0x02_u8 },
                        { 0x03_u8 } } },
                    0xfffffffd
                }
            },
            chain::outputs
            {
                chain::output{ 1'000u,
                    chain::script{ base16_chunk("51"), false } },
                chain::output{ 2'000u,
                    chain::script{ base16_chunk("52"), false } }
            },
            42u
        };

        if (resolved)
            for (const auto& input: *out.inputs_ptr())
                input->prevout = parent;

        return out;
    }

    chain::block block(const chain::transaction& tx) const
    {
        return
        {
            chain::header
            {
                1u,
                genesis_.hash(),
                hash_digest{ 0x42_u8 },
                1u,
                1u,
                1u
            },
            chain::transactions{ tx }
        };
    }

    chain::block spending_block(const chain::script& input_script,
        const chain::witness& input_witness,
        const chain::script& prevout_script) const
    {
        chain::transaction parent
        {
            1u,
            chain::inputs
            {
                chain::input{ chain::point{},
                    chain::script{ base16_chunk("0101"), false },
                    max_input_sequence }
            },
            chain::outputs{ chain::output{ 1'000u, prevout_script } },
            0u
        };
        chain::transaction spender
        {
            2u,
            chain::inputs
            {
                chain::input{ chain::point{ parent.hash(false), 0u },
                    input_script, input_witness, max_input_sequence }
            },
            chain::outputs
            {
                chain::output{ 500u,
                    chain::script{ base16_chunk("51"), false } }
            },
            0u
        };
        spender.inputs_ptr()->front()->prevout =
            parent.outputs_ptr()->front();

        return
        {
            chain::header
            {
                1u,
                genesis_.hash(),
                hash_digest{ 0x42_u8 },
                1u,
                1u,
                1u
            },
            chain::transactions{ parent, spender }
        };
    }

    chain::block signed_pay_key_hash_block() const
    {
        const ec_secret secret{ 0x42_u8 };
        ec_compressed key{};
        BOOST_REQUIRE(secret_to_public(key, secret));
        const data_chunk key_data{ key.begin(), key.end() };
        const chain::script prevout_script{
            script::to_pay_key_hash_pattern(bitcoin_short_hash(key_data)) };
        const chain::transaction parent
        {
            1u,
            chain::inputs
            {
                chain::input{ chain::point{},
                    chain::script{ base16_chunk("0101"), false },
                    max_input_sequence }
            },
            chain::outputs{ chain::output{ 1'000u, prevout_script } },
            0u
        };
        const chain::point previous{ parent.hash(false), 0u };
        const chain::outputs outputs
        {
            chain::output{ 500u,
                chain::script{ base16_chunk("51"), false } }
        };
        chain::transaction unsigned_spender
        {
            1u,
            chain::inputs
            {
                chain::input{ previous, chain::script{},
                    max_input_sequence }
            },
            outputs,
            0u
        };
        unsigned_spender.inputs_ptr()->front()->prevout =
            parent.outputs_ptr()->front();

        endorsement signature{};
        BOOST_REQUIRE(unsigned_spender.create_endorsement(signature, secret,
            prevout_script, 0u, 1'000u, coverage::hash_all,
            script_version::unversioned, flags::no_rules));
        const chain::script input_script{ operations
        {
            operation{ signature, false },
            operation{ key_data, false }
        }};
        chain::transaction spender
        {
            1u,
            chain::inputs
            {
                chain::input{ previous, input_script, max_input_sequence }
            },
            outputs,
            0u
        };
        spender.inputs_ptr()->front()->prevout =
            parent.outputs_ptr()->front();

        return
        {
            chain::header
            {
                1u,
                genesis_.hash(),
                hash_digest{ 0x42_u8 },
                1u,
                1u,
                1u
            },
            chain::transactions{ parent, spender }
        };
    }

    code connect(const chain::script& input_script,
        const chain::witness& input_witness,
        const chain::script& prevout_script, uint32_t active_flags)
    {
        const auto candidate = spending_block(input_script, input_witness,
            prevout_script);
        const auto& canonical = *candidate.transactions_ptr()->at(1u);
        const chain::context state{ active_flags };
        const auto expected = canonical.connect(state);

        BOOST_REQUIRE(query_.set(candidate,
            database::context{ 0u, 1u, 0u }, false, false));
        const auto frame = query_.get_block_frame(
            query_.to_header(candidate.hash()));
        auto access = query_.get_block_access(frame);
        BOOST_REQUIRE(frame);
        BOOST_REQUIRE(access);
        BOOST_REQUIRE_EQUAL(frame.transactions().size(), 2u);

        const node::archive_transaction archived{ frame, access, 1u };
        BOOST_REQUIRE(archived);
        const auto actual = archived.connect(state);
        BOOST_CHECK_EQUAL(actual, expected);
        return actual;
    }

    database::settings settings_;
    node::store store_;
    node::query query_;
    chain::block genesis_;
};

static constexpr auto taproot_rules = flags::bip141_rule |
    flags::bip143_rule | flags::bip341_rule | flags::bip342_rule;
static const data_chunk tapleaf_script{ to_value(opcode::push_positive_1) };
static const auto c0_program = base16_chunk(
    "81d6ccecd0da56aafd816eb5548c4aec7342287fe7cdd2781140d2d162f0f88a");
static const auto c0_control = base16_chunk(
    "c0d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d");
static const auto c2_program = base16_chunk(
    "f608ee80bd1b9cf910a33d91a31f2d67ebe8994e2c8ce62dad6697be5d36b334");
static const auto c2_control = base16_chunk(
    "c2d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d");

static chain::script taproot_prevout(const data_chunk& program) NOEXCEPT
{
    return chain::script{ script::to_pay_witness_taproot_pattern(
        unsafe_array_cast<uint8_t, hash_size>(program.data())) };
}

BOOST_AUTO_TEST_CASE(archive_script__copy__rebinds_inline_storage)
{
    const short_hash program{ 0x42_u8 };
    const auto expected = chain::script{
        script::to_pay_key_hash_pattern(program) }.to_data(false);
    const auto original = node::archive_script::to_pay_key_hash(program);
    const auto copy = original;

    BOOST_CHECK_EQUAL(original.data(), data_slice{ expected });
    BOOST_CHECK_EQUAL(copy.data(), data_slice{ expected });
    BOOST_CHECK_NE(original.data().data(), copy.data().data());
}

BOOST_FIXTURE_TEST_CASE(archive_transaction__signature_hash__canonical_matrix,
    archive_fixture)
{
    const auto tx = transaction();
    const auto archived_block = block(tx);
    BOOST_REQUIRE(query_.set(archived_block,
        database::context{ 0u, 1u, 0u }, false, false));

    const auto frame = query_.get_block_frame(
        query_.to_header(archived_block.hash()));
    auto access = query_.get_block_access(frame);
    BOOST_REQUIRE(frame);
    BOOST_REQUIRE(access);
    BOOST_REQUIRE_EQUAL(frame.transactions().size(), 1u);

    const node::archive_transaction archived{ frame, access, 0u };
    BOOST_REQUIRE(archived);
    BOOST_CHECK_EQUAL(archived.inputs(), tx.inputs());
    BOOST_CHECK_EQUAL(archived.outputs(), tx.outputs());

    const chain::script script{ base16_chunk("515293ac"), false };
    const auto script_bytes = script.to_data(false);
    const chain::script_view script_view{ script_bytes };
    const chain::script_subview subscript{ script_view, 0u };
    const hash_cptr no_tapleaf{};
    constexpr auto bip143 = flags::bip141_rule | flags::bip143_rule;
    constexpr auto bip342 = bip143 | flags::bip341_rule | flags::bip342_rule;
    constexpr std::array<uint8_t, 7u> modes
    {
        coverage::hash_default,
        coverage::hash_all,
        coverage::hash_none,
        coverage::hash_single,
        coverage::all_anyone_can_pay,
        coverage::none_anyone_can_pay,
        coverage::single_anyone_can_pay
    };

    const auto value = tx.inputs_ptr()->front()->prevout->value();
    for (size_t input{}; input < tx.inputs(); ++input)
    {
        const auto canonical_input =
            std::next(tx.inputs_ptr()->begin(), input);
        const chain::witness_view witness{ archived.input_witness(input) };
        BOOST_REQUIRE(witness.is_valid());
        for (const auto mode: modes)
        {
            for (const auto [version, active]:
                std::array<std::pair<script_version, uint32_t>, 3u>
                {{
                    { script_version::unversioned, flags::no_rules },
                    { script_version::segwit, bip143 },
                    { script_version::taproot, bip342 }
                }})
            {
                hash_digest expected{};
                hash_digest actual{};
                BOOST_TEST_CONTEXT("input=" << input << " mode=" <<
                    possible_narrow_cast<size_t>(mode) << " version=" <<
                    static_cast<size_t>(version))
                {
                    BOOST_REQUIRE(tx.signature_hash(expected, canonical_input,
                        script, value, no_tapleaf, version, mode, active));
                    BOOST_REQUIRE(archived.signature_hash(actual, input,
                        subscript, value, no_tapleaf, witness.annex(), version,
                        mode, active));
                    BOOST_CHECK_EQUAL(actual, expected);
                }
            }
        }
    }

    chain::script leaf{ base16_chunk("51ab52ac"), false };
    const auto tapleaf = to_shared(taproot::leaf_hash(tapscript_version,
        leaf));
    leaf.offset = std::next(leaf.ops().begin(), 2u);
    const auto leaf_bytes = leaf.to_data(false);
    const chain::script_view leaf_view{ leaf_bytes };
    const chain::script_subview leaf_subscript{ leaf_view, 0u };
    const chain::witness_view witness{ archived.input_witness(0u) };
    BOOST_REQUIRE(witness.is_valid());
    const auto canonical_input = tx.inputs_ptr()->begin();
    hash_digest expected{};
    hash_digest actual{};
    hash_digest without_separator{};
    BOOST_REQUIRE(tx.signature_hash(expected, canonical_input, leaf, value,
        tapleaf, script_version::taproot, coverage::hash_default, bip342));
    BOOST_REQUIRE(archived.signature_hash(actual, 0u, leaf_subscript, value,
        tapleaf, witness.annex(), script_version::taproot,
        coverage::hash_default, bip342, 1u));
    BOOST_REQUIRE(archived.signature_hash(without_separator, 0u,
        leaf_subscript, value, tapleaf, witness.annex(),
        script_version::taproot, coverage::hash_default, bip342));
    BOOST_CHECK_EQUAL(actual, expected);
    BOOST_CHECK_NE(actual, without_separator);

    const node::archive_transaction invalid{ frame, access, 1u };
    BOOST_CHECK(!invalid);
    hash_digest unused{};
    BOOST_CHECK(!invalid.signature_hash(unused, 0u, subscript, value,
        no_tapleaf, {}, script_version::unversioned, coverage::hash_all,
        flags::no_rules));
}

BOOST_FIXTURE_TEST_CASE(archive_transaction__signature_hash__missing_prevout,
    archive_fixture)
{
    const auto tx = transaction(false);
    const auto archived_block = block(tx);
    BOOST_REQUIRE(query_.set(archived_block,
        database::context{ 0u, 1u, 0u }, false, false));

    const auto frame = query_.get_block_frame(
        query_.to_header(archived_block.hash()));
    auto access = query_.get_block_access(frame);
    BOOST_REQUIRE(frame);
    BOOST_REQUIRE(access);

    const node::archive_transaction archived{ frame, access, 0u };
    BOOST_REQUIRE(archived);
    BOOST_REQUIRE(frame.inputs().front().prevout_row.is_terminal());

    constexpr auto active = flags::bip141_rule | flags::bip143_rule |
        flags::bip341_rule | flags::bip342_rule;
    const chain::script_view script{};
    const chain::script_subview subscript{ script, 0u };
    const hash_cptr tapleaf{};
    hash_digest out{};
    BOOST_CHECK(!archived.signature_hash(out, 0u, subscript, 0u, tapleaf,
        {}, script_version::taproot, coverage::hash_default, active));
    BOOST_CHECK(!archived.signature_hash(out, 0u, subscript, 0u, tapleaf,
        {}, script_version::taproot, coverage::all_anyone_can_pay, active));
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__capture__pay_key_hash_digest_is_canonical,
    archive_fixture)
{
    const auto candidate = signed_pay_key_hash_block();
    const auto& canonical = *candidate.transactions_ptr()->at(1u);
    const chain::context state{ flags::bip16_rule };
    auto& rows = signatures::ecdsa_rows();
    rows.clear();

    hash_digest expected{};
    const signatures canonical_capture{ .enabled = true };
    BOOST_REQUIRE(!canonical.connect(state, canonical_capture));
    BOOST_REQUIRE(canonical_capture.batched.load());
    BOOST_REQUIRE_EQUAL(rows.groups(), one);
    rows.for_each([&](const hash_digest& digest, auto, auto) NOEXCEPT
    {
        expected = digest;
    });
    BOOST_REQUIRE(rows.verify());
    rows.clear();

    BOOST_REQUIRE(query_.set(candidate,
        database::context{ 0u, 1u, 0u }, false, false));
    const auto frame = query_.get_block_frame(
        query_.to_header(candidate.hash()));
    auto access = query_.get_block_access(frame);
    BOOST_REQUIRE(frame);
    BOOST_REQUIRE(access);

    const node::archive_transaction archived{ frame, access, 1u };
    const signatures archive_capture{ .enabled = true };
    BOOST_REQUIRE(archived);
    BOOST_REQUIRE(!archived.connect(state, archive_capture));
    BOOST_REQUIRE(archive_capture.batched.load());
    BOOST_REQUIRE_EQUAL(rows.groups(), one);

    hash_digest actual{};
    rows.for_each([&](const hash_digest& digest, auto, auto) NOEXCEPT
    {
        actual = digest;
    });
    BOOST_CHECK_EQUAL(actual, expected);
    BOOST_CHECK(rows.verify());
    rows.clear();
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__capture__taproot_commitment_is_canonical,
    archive_fixture)
{
    const chain::witness witness{ data_stack{ tapleaf_script, c0_control } };
    const auto candidate = spending_block({}, witness,
        taproot_prevout(c0_program));
    const auto& canonical = *candidate.transactions_ptr()->at(1u);
    const chain::context state{ taproot_rules };
    auto& rows = signatures::commitment_rows();
    rows.clear();

    const signatures canonical_capture{ .enabled = true };
    BOOST_REQUIRE(!canonical.connect(state, canonical_capture));
    BOOST_REQUIRE(canonical_capture.batched.load());
    BOOST_REQUIRE_EQUAL(rows.rows().size(), one);
    const auto expected = rows.rows().front();
    BOOST_REQUIRE(rows.verify());
    rows.clear();

    BOOST_REQUIRE(query_.set(candidate,
        database::context{ 0u, 1u, 0u }, false, false));
    auto validation = query_.get_validation_frame(
        query_.to_header(candidate.hash()));
    BOOST_REQUIRE(validation);

    const node::archive_transaction archived{ validation.frame(),
        validation.access(), 1u };
    const signatures archive_capture{ .enabled = true };
    BOOST_REQUIRE(archived);
    BOOST_REQUIRE(!archived.connect(state, archive_capture));
    BOOST_REQUIRE(archive_capture.batched.load());
    BOOST_REQUIRE_EQUAL(rows.rows().size(), one);
    const auto& actual = rows.rows().front();
    BOOST_CHECK_EQUAL(actual.internal_key, expected.internal_key);
    BOOST_CHECK_EQUAL(actual.tweak, expected.tweak);
    BOOST_CHECK_EQUAL(actual.tweaked_key, expected.tweaked_key);
    BOOST_CHECK_EQUAL(actual.parity, expected.parity);
    BOOST_REQUIRE(rows.verify());
    rows.clear();
}

BOOST_FIXTURE_TEST_CASE(archive_program_source__run__borrows_archive_script,
    archive_fixture)
{
    const auto tx = transaction();
    const auto archived_block = block(tx);
    BOOST_REQUIRE(query_.set(archived_block,
        database::context{ 0u, 1u, 0u }, false, false));

    const auto frame = query_.get_block_frame(
        query_.to_header(archived_block.hash()));
    auto access = query_.get_block_access(frame);
    BOOST_REQUIRE(frame);
    BOOST_REQUIRE(access);

    const node::archive_transaction archived{ frame, access, 0u };
    BOOST_REQUIRE(archived);

    using stack = machine::view_contiguous_stack;
    using program = machine::program<stack, node::archive_program_source>;
    using interpreter = machine::interpreter<stack, program>;
    const chain::signatures capture{};

    interpreter input{ archived, 0u, flags::no_rules, capture };
    BOOST_REQUIRE(!input.run());

    // Borrowed push, verify, leaving the input-script true on a clean stack.
    const auto bytes = base16_chunk("010169");
    const node::archive_script script{ bytes };
    interpreter output{ std::move(input), script };
    BOOST_REQUIRE(!output.run());
    BOOST_CHECK(output.is_true(true));
}

BOOST_FIXTURE_TEST_CASE(archive_program_source__witness__borrows_stack_elements,
    archive_fixture)
{
    const auto tx = transaction();
    const auto archived_block = block(tx);
    BOOST_REQUIRE(query_.set(archived_block,
        database::context{ 0u, 1u, 0u }, false, false));

    const auto frame = query_.get_block_frame(
        query_.to_header(archived_block.hash()));
    auto access = query_.get_block_access(frame);
    BOOST_REQUIRE(frame);
    BOOST_REQUIRE(access);

    const node::archive_transaction archived{ frame, access, 0u };
    BOOST_REQUIRE(archived);

    const chain::witness_view serialized{ archived.input_witness(0u) };
    BOOST_REQUIRE(serialized.is_valid());
    const data_chunk appended{ 0x01_u8 };
    const node::archive_witness witness{ serialized, one, appended };

    using stack = machine::view_contiguous_stack;
    using program = machine::program<stack, node::archive_program_source>;
    using interpreter = machine::interpreter<stack, program>;
    const chain::signatures capture{};
    const data_chunk bytes{ to_value(opcode::equal) };
    const node::archive_script script{ bytes };
    constexpr auto active = flags::bip141_rule | flags::bip143_rule;

    interpreter instance{ archived, 0u, script, active,
        script_version::segwit, witness, capture };
    BOOST_REQUIRE(!instance.run());
    BOOST_CHECK(instance.is_true(true));
}

BOOST_FIXTURE_TEST_CASE(archive_program_source__connect__legacy__canonical,
    archive_fixture)
{
    const chain::script input{ operations{ { opcode::push_positive_1 } } };
    const chain::script prevout{ operations
    {
        { opcode::push_positive_1 },
        { opcode::equal }
    }};
    BOOST_CHECK(!connect(input, {}, prevout, flags::no_rules));
}

BOOST_FIXTURE_TEST_CASE(archive_program_source__connect__roller__canonical,
    archive_fixture)
{
    const chain::script input{ operations
    {
        { opcode::push_positive_1 },
        { opcode::push_size_0 }
    }};
    const chain::script prevout{ operations{ { opcode::roll } } };
    BOOST_CHECK(!connect(input, {}, prevout, flags::no_rules));
}

BOOST_FIXTURE_TEST_CASE(
    archive_transaction__connect__missing_prevout__expected,
    archive_fixture)
{
    const auto candidate = block(transaction(false));
    BOOST_REQUIRE(query_.set(candidate,
        database::context{ 0u, 1u, 0u }, false, false));
    const auto frame = query_.get_block_frame(
        query_.to_header(candidate.hash()));
    auto access = query_.get_block_access(frame);
    BOOST_REQUIRE(frame);
    BOOST_REQUIRE(access);

    const node::archive_transaction archived{ frame, access, 0u };
    BOOST_REQUIRE(archived);
    BOOST_CHECK_EQUAL(archived.connect(chain::context{}),
        system::error::missing_previous_output);
}

BOOST_FIXTURE_TEST_CASE(archive_program_source__connect__p2sh__canonical,
    archive_fixture)
{
    const chain::script embedded{ operations{ { opcode::push_positive_1 } } };
    const auto bytes = embedded.to_data(false);
    const chain::script input{ operations{ operation{ bytes, false } } };
    const chain::script prevout{ script::to_pay_script_hash_pattern(
        bitcoin_short_hash(bytes)) };
    BOOST_CHECK(!connect(input, {}, prevout, flags::bip16_rule));
}

BOOST_FIXTURE_TEST_CASE(archive_program_source__connect__p2wsh__canonical,
    archive_fixture)
{
    const data_chunk bytes{ to_value(opcode::push_positive_1) };
    const chain::script prevout{ script::to_pay_witness_script_hash_pattern(
        sha256_hash(bytes)) };
    const chain::witness witness{ data_stack{ bytes } };
    BOOST_CHECK(!connect({}, witness, prevout,
        flags::bip141_rule | flags::bip143_rule));
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__connect__nested_p2sh_p2wsh__canonical,
    archive_fixture)
{
    const data_chunk witness_script{ to_value(opcode::push_positive_1) };
    const chain::script program{ script::to_pay_witness_script_hash_pattern(
        sha256_hash(witness_script)) };
    const auto program_bytes = program.to_data(false);
    const chain::script input{ operations{
        operation{ program_bytes, false } } };
    const chain::script prevout{ script::to_pay_script_hash_pattern(
        bitcoin_short_hash(program_bytes)) };
    const chain::witness witness{ data_stack{ witness_script } };
    BOOST_CHECK(!connect(input, witness, prevout, flags::bip16_rule |
        flags::bip141_rule | flags::bip143_rule));
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__connect__p2wsh_wrong_hash__canonical,
    archive_fixture)
{
    const data_chunk committed{ to_value(opcode::push_positive_1) };
    const data_chunk witnessed{ to_value(opcode::push_positive_2) };
    const chain::script prevout{ script::to_pay_witness_script_hash_pattern(
        sha256_hash(committed)) };
    const chain::witness witness{ data_stack{ witnessed } };
    BOOST_CHECK_EQUAL(connect({}, witness, prevout,
        flags::bip141_rule | flags::bip143_rule),
        system::error::invalid_witness);
}

BOOST_FIXTURE_TEST_CASE(archive_program_source__connect__p2wpkh__canonical,
    archive_fixture)
{
    const auto key = base16_chunk(
        "03dcfd9e580de35d8c2060d76dbf9e5561fe20febd2e64380e860a4d59f15ac864");
    const chain::script prevout{ script::to_pay_witness_key_hash_pattern(
        bitcoin_short_hash(key)) };
    const chain::witness witness{ data_stack{ { 0x01_u8 }, key } };
    BOOST_CHECK(connect({}, witness, prevout,
        flags::bip141_rule | flags::bip143_rule));
}

BOOST_FIXTURE_TEST_CASE(archive_program_source__connect__taproot_script__canonical,
    archive_fixture)
{
    const chain::witness witness{ data_stack{ tapleaf_script, c0_control } };
    BOOST_CHECK(!connect({}, witness, taproot_prevout(c0_program),
        taproot_rules));
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__connect__taproot_script_with_annex__canonical,
    archive_fixture)
{
    const chain::witness witness{ data_stack{ tapleaf_script, c0_control,
        { taproot_annex_prefix, 0xaa_u8 } } };
    BOOST_CHECK(!connect({}, witness, taproot_prevout(c0_program),
        taproot_rules));
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__connect__taproot_bad_commitment__canonical,
    archive_fixture)
{
    const chain::witness witness{ data_stack{ tapleaf_script, c0_control } };
    BOOST_CHECK_EQUAL(connect({}, witness, taproot_prevout(c2_program),
        taproot_rules), system::error::invalid_commitment);
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__connect__taproot_future_leaf__canonical,
    archive_fixture)
{
    const chain::witness witness{ data_stack{ tapleaf_script, c2_control } };
    BOOST_CHECK(!connect({}, witness, taproot_prevout(c2_program),
        taproot_rules));
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__connect__taproot_bad_control__canonical,
    archive_fixture)
{
    const chain::witness witness{ data_stack{ tapleaf_script,
        data_chunk(ec_xonly_size, 0xc2_u8) } };
    BOOST_CHECK_EQUAL(connect({}, witness, taproot_prevout(c2_program),
        taproot_rules), system::error::invalid_witness);
}

BOOST_FIXTURE_TEST_CASE(
    archive_program_source__connect__taproot_key_with_annex__canonical,
    archive_fixture)
{
    const chain::witness witness{ data_stack{ { 0x24_u8 },
        { taproot_annex_prefix, 0xaa_u8 } } };
    BOOST_CHECK(connect({}, witness, taproot_prevout(c0_program),
        taproot_rules));
}

BOOST_AUTO_TEST_SUITE_END()
