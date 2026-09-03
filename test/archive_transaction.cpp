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

    database::settings settings_;
    node::store store_;
    node::query query_;
    chain::block genesis_;
};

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
                        subscript, value, no_tapleaf, version, mode, active));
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
    const auto canonical_input = tx.inputs_ptr()->begin();
    hash_digest expected{};
    hash_digest actual{};
    hash_digest without_separator{};
    BOOST_REQUIRE(tx.signature_hash(expected, canonical_input, leaf, value,
        tapleaf, script_version::taproot, coverage::hash_default, bip342));
    BOOST_REQUIRE(archived.signature_hash(actual, 0u, leaf_subscript, value,
        tapleaf, script_version::taproot, coverage::hash_default, bip342,
        1u));
    BOOST_REQUIRE(archived.signature_hash(without_separator, 0u,
        leaf_subscript, value, tapleaf, script_version::taproot,
        coverage::hash_default, bip342));
    BOOST_CHECK_EQUAL(actual, expected);
    BOOST_CHECK_NE(actual, without_separator);

    const node::archive_transaction invalid{ frame, access, 1u };
    BOOST_CHECK(!invalid);
    hash_digest unused{};
    BOOST_CHECK(!invalid.signature_hash(unused, 0u, subscript, value,
        no_tapleaf, script_version::unversioned, coverage::hash_all,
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
        script_version::taproot, coverage::hash_default, active));
    BOOST_CHECK(!archived.signature_hash(out, 0u, subscript, 0u, tapleaf,
        script_version::taproot, coverage::all_anyone_can_pay, active));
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
    const chain::script_view script{ bytes };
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
    const chain::script_view script{ bytes };
    constexpr auto active = flags::bip141_rule | flags::bip143_rule;

    interpreter instance{ archived, 0u, script, active,
        script_version::segwit, witness, capture };
    BOOST_REQUIRE(!instance.run());
    BOOST_CHECK(instance.is_true(true));
}

BOOST_AUTO_TEST_SUITE_END()
