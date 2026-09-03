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
#include <bitcoin/node/archive_transaction.hpp>

#include <bitcoin/node/archive_program_source.hpp>
#include <bitcoin/node/define.hpp>

namespace libbitcoin {
namespace node {

using namespace system;
using namespace system::chain;

namespace {

template <typename Hasher, typename Write>
hash_digest generate_hash(Write&& write) NOEXCEPT
{
    hash_digest out{};
    stream::out::fast stream{ out };
    Hasher sink{ stream };
    write(sink);
    sink.flush();
    return out;
}

} // namespace

archive_transaction::archive_transaction(const frame& block,
    const access& bytes, size_t index) NOEXCEPT
  : block_(block), bytes_(bytes),
    tx_(index < block.transactions().size() ?
        &block.transactions()[index] : nullptr)
{
}

archive_transaction::operator bool() const NOEXCEPT
{
    return tx_ && bytes_ &&
        contains(tx_->input_begin, tx_->input_count, block_.inputs().size()) &&
        contains(tx_->output_begin, tx_->output_count,
            block_.outputs().size());
}

size_t archive_transaction::inputs() const NOEXCEPT
{
    BC_ASSERT(*this);
    return tx_->input_count;
}

size_t archive_transaction::outputs() const NOEXCEPT
{
    BC_ASSERT(*this);
    return tx_->output_count;
}

uint32_t archive_transaction::version() const NOEXCEPT
{
    BC_ASSERT(*this);
    return tx_->version;
}

uint32_t archive_transaction::locktime() const NOEXCEPT
{
    BC_ASSERT(*this);
    return tx_->locktime;
}

const archive_transaction::input& archive_transaction::input_at(
    size_t index) const NOEXCEPT
{
    BC_ASSERT(*this && index < inputs());
    return block_.inputs()[tx_->input_begin + index];
}

const archive_transaction::output& archive_transaction::output_at(
    size_t index) const NOEXCEPT
{
    BC_ASSERT(*this && index < outputs());
    return block_.outputs()[tx_->output_begin + index];
}

data_slice archive_transaction::input_script(size_t index) const NOEXCEPT
{
    return bytes_.input_script(input_at(index));
}

data_slice archive_transaction::input_witness(size_t index) const NOEXCEPT
{
    return bytes_.input_witness(input_at(index));
}

data_slice archive_transaction::prevout_script(size_t index) const NOEXCEPT
{
    return bytes_.prevout_script(input_at(index));
}

code archive_transaction::connect(const context& ctx) const NOEXCEPT
{
    return connect(ctx, {});
}

code archive_transaction::connect(const context& ctx,
    const signatures& capture) const NOEXCEPT
{
    BC_ASSERT(*this);
    if (is_coinbase())
        return system::error::transaction_success;

    for (size_t input{}; input < inputs(); ++input)
        if (const auto ec = connect_input(ctx, input, capture))
            return ec;

    return system::error::transaction_success;
}

bool archive_transaction::signature_hash(hash_digest& out, size_t input,
    const script_subview& subscript, uint64_t value,
    const hash_cptr& tapleaf, script_version version, uint8_t sighash_flags,
    uint32_t active_flags, uint32_t separator) const NOEXCEPT
{
    if (!*this || is_coinbase() || input >= inputs())
        return false;

    const auto taproot = version == script_version::taproot &&
        to_bool(active_flags & flags::bip342_rule);
    if (taproot && !sighash::anyone_can_pay(sighash_flags) && !has_prevouts())
        return false;

    return sighash::generate(out, sighash_source{ *this, input }, subscript,
        value, tapleaf, version, sighash_flags, active_flags, separator);
}

bool archive_transaction::contains(size_t begin, size_t count,
    size_t size) NOEXCEPT
{
    return begin <= size && count <= size - begin;
}

bool archive_transaction::is_coinbase() const NOEXCEPT
{
    BC_ASSERT(*this);
    return tx_->coinbase;
}

bool archive_transaction::has_prevout(size_t input) const NOEXCEPT
{
    return !input_at(input).prevout_row.is_terminal();
}

bool archive_transaction::has_prevouts() const NOEXCEPT
{
    for (size_t input{}; input < inputs(); ++input)
        if (!has_prevout(input))
            return false;

    return true;
}

code archive_transaction::connect_input(const context& ctx, size_t input,
    const signatures& capture) const NOEXCEPT
{
    using namespace machine;
    using linked_program = program<view_linked_stack,
        archive_program_source>;
    using linked_interpreter = interpreter<view_linked_stack,
        linked_program>;
    using contiguous_program = program<view_contiguous_stack,
        archive_program_source>;
    using contiguous_interpreter = interpreter<view_contiguous_stack,
        contiguous_program>;

    if (!has_prevout(input))
        return system::error::missing_previous_output;

    const script_view script{ input_script(input) };
    const script_view prevout{ prevout_script(input) };
    if (script.is_roller() || prevout.is_roller())
        return linked_interpreter::connect(ctx, *this, input, capture);

    return contiguous_interpreter::connect(ctx, *this, input, capture);
}

data_slice archive_transaction::annex(size_t input) const NOEXCEPT
{
    return witness_view{ bytes_.input_witness(input_at(input)) }.annex();
}

void archive_transaction::write_script(writer& sink,
    const data_slice& script) NOEXCEPT
{
    sink.write_variable(script.size());
    sink.write_bytes(script);
}

void archive_transaction::write_point(writer& sink, size_t input) const NOEXCEPT
{
    input_at(input).previous.to_data(sink);
}

void archive_transaction::write_output(writer& sink,
    size_t output) const NOEXCEPT
{
    const auto& out = output_at(output);
    sink.write_8_bytes_little_endian(out.value);
    write_script(sink, bytes_.output_script(out));
}

void archive_transaction::write_prevout_script(writer& sink,
    size_t input) const NOEXCEPT
{
    BC_ASSERT(has_prevout(input));
    write_script(sink, bytes_.prevout_script(input_at(input)));
}

const archive_transaction::base_cache&
archive_transaction::single_cache() const NOEXCEPT
{
    if (!single_)
    {
        single_.emplace(base_cache
        {
            generate_hash<hash::sha256::fast>([this](auto& sink) NOEXCEPT
            {
                for (size_t input{}; input < inputs(); ++input)
                    write_point(sink, input);
            }),
            generate_hash<hash::sha256::fast>([this](auto& sink) NOEXCEPT
            {
                for (size_t input{}; input < inputs(); ++input)
                    sink.write_4_bytes_little_endian(input_at(input).sequence);
            }),
            generate_hash<hash::sha256::fast>([this](auto& sink) NOEXCEPT
            {
                for (size_t output{}; output < outputs(); ++output)
                    write_output(sink, output);
            })
        });
    }

    return *single_;
}

const archive_transaction::base_cache&
archive_transaction::double_cache() const NOEXCEPT
{
    if (!double_)
    {
        const auto& single = single_cache();
        double_.emplace(base_cache
        {
            sha256_hash(single.points),
            sha256_hash(single.sequences),
            sha256_hash(single.outputs)
        });
    }

    return *double_;
}

const archive_transaction::prevout_cache&
archive_transaction::prevouts_cache() const NOEXCEPT
{
    BC_ASSERT(has_prevouts());
    if (!prevouts_)
    {
        prevouts_.emplace(prevout_cache
        {
            generate_hash<hash::sha256::fast>([this](auto& sink) NOEXCEPT
            {
                for (size_t input{}; input < inputs(); ++input)
                    sink.write_8_bytes_little_endian(
                        input_at(input).prevout_value);
            }),
            generate_hash<hash::sha256::fast>([this](auto& sink) NOEXCEPT
            {
                for (size_t input{}; input < inputs(); ++input)
                    write_prevout_script(sink, input);
            })
        });
    }

    return *prevouts_;
}

hash_digest archive_transaction::single_hash_output(
    size_t output) const NOEXCEPT
{
    return generate_hash<hash::sha256::fast>([this, output](auto& sink)
        NOEXCEPT
    {
        write_output(sink, output);
    });
}

hash_digest archive_transaction::double_hash_output(
    size_t output) const NOEXCEPT
{
    return generate_hash<hash::sha256x2::fast>([this, output](auto& sink)
        NOEXCEPT
    {
        write_output(sink, output);
    });
}

// sighash_source
// ----------------------------------------------------------------------------

archive_transaction::sighash_source::sighash_source(
    const archive_transaction& tx, size_t input) NOEXCEPT
  : tx_(tx), input_(input)
{
}

bool archive_transaction::sighash_source::is_coinbase() const NOEXCEPT
{
    return tx_.is_coinbase();
}

size_t archive_transaction::sighash_source::inputs() const NOEXCEPT
{
    return tx_.inputs();
}

size_t archive_transaction::sighash_source::outputs() const NOEXCEPT
{
    return tx_.outputs();
}

uint32_t archive_transaction::sighash_source::version() const NOEXCEPT
{
    return tx_.tx_->version;
}

uint32_t archive_transaction::sighash_source::locktime() const NOEXCEPT
{
    return tx_.tx_->locktime;
}

uint32_t archive_transaction::sighash_source::input_index() const NOEXCEPT
{
    return possible_narrow_cast<uint32_t>(input_);
}

uint32_t archive_transaction::sighash_source::sequence(
    size_t input) const NOEXCEPT
{
    return tx_.input_at(input).sequence;
}

void archive_transaction::sighash_source::write_point(writer& sink,
    size_t input) const NOEXCEPT
{
    tx_.write_point(sink, input);
}

void archive_transaction::sighash_source::write_output(writer& sink,
    size_t output) const NOEXCEPT
{
    tx_.write_output(sink, output);
}

bool archive_transaction::sighash_source::has_prevout() const NOEXCEPT
{
    return tx_.has_prevout(input_);
}

void archive_transaction::sighash_source::write_prevout_script(
    writer& sink) const NOEXCEPT
{
    tx_.write_prevout_script(sink, input_);
}

bool archive_transaction::sighash_source::has_annex() const NOEXCEPT
{
    return !tx_.annex(input_).empty();
}

hash_digest archive_transaction::sighash_source::annex_hash() const NOEXCEPT
{
    const auto annex = tx_.annex(input_);
    return generate_hash<hash::sha256::fast>([&annex](auto& sink) NOEXCEPT
    {
        sink.write_variable(annex.size());
        sink.write_bytes(annex);
    });
}

const hash_digest&
archive_transaction::sighash_source::double_hash_points() const NOEXCEPT
{
    return tx_.double_cache().points;
}

const hash_digest&
archive_transaction::sighash_source::double_hash_sequences() const NOEXCEPT
{
    return tx_.double_cache().sequences;
}

const hash_digest&
archive_transaction::sighash_source::double_hash_outputs() const NOEXCEPT
{
    return tx_.double_cache().outputs;
}

hash_digest archive_transaction::sighash_source::double_hash_output(
    size_t output) const NOEXCEPT
{
    return tx_.double_hash_output(output);
}

const hash_digest&
archive_transaction::sighash_source::single_hash_points() const NOEXCEPT
{
    return tx_.single_cache().points;
}

const hash_digest&
archive_transaction::sighash_source::single_hash_amounts() const NOEXCEPT
{
    return tx_.prevouts_cache().amounts;
}

const hash_digest&
archive_transaction::sighash_source::single_hash_scripts() const NOEXCEPT
{
    return tx_.prevouts_cache().scripts;
}

const hash_digest&
archive_transaction::sighash_source::single_hash_sequences() const NOEXCEPT
{
    return tx_.single_cache().sequences;
}

const hash_digest&
archive_transaction::sighash_source::single_hash_outputs() const NOEXCEPT
{
    return tx_.single_cache().outputs;
}

hash_digest archive_transaction::sighash_source::single_hash_output(
    size_t output) const NOEXCEPT
{
    return tx_.single_hash_output(output);
}

} // namespace node
} // namespace libbitcoin
