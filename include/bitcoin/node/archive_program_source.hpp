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
#ifndef LIBBITCOIN_NODE_ARCHIVE_PROGRAM_SOURCE_HPP
#define LIBBITCOIN_NODE_ARCHIVE_PROGRAM_SOURCE_HPP

#include <algorithm>
#include <array>
#include <iterator>
#include <span>
#include <bitcoin/node/archive_transaction.hpp>
#include <bitcoin/node/define.hpp>

namespace libbitcoin {
namespace node {

/// A script handle that either borrows immutable bytes or owns one small
/// synthesized script inline. A view is formed only after the handle reaches
/// its final storage, so copying this value cannot leave a self-reference.
class archive_script final
{
public:
    DEFAULT_COPY_MOVE_DESTRUCT(archive_script);

    constexpr archive_script() NOEXCEPT = default;

    constexpr explicit archive_script(
        const system::data_slice& script) NOEXCEPT
      : borrowed_(script)
    {
    }

    static archive_script to_pay_key_hash(
        const system::data_slice& program) NOEXCEPT
    {
        using system::chain::opcode;
        BC_ASSERT(program.size() == system::short_hash_size);

        archive_script out{};
        auto byte = out.inline_.begin();
        *byte++ = to_value(opcode::dup);
        *byte++ = to_value(opcode::hash160);
        *byte++ = to_value(opcode::push_size_20);
        byte = std::copy(program.begin(), program.end(), byte);
        *byte++ = to_value(opcode::equalverify);
        *byte++ = to_value(opcode::checksig);
        BC_ASSERT(byte == out.inline_.end());
        out.inline_size_ = system::possible_narrow_cast<uint8_t>(
            out.inline_.size());
        return out;
    }

    static archive_script checksig() NOEXCEPT
    {
        return to_opcode(system::chain::opcode::checksig);
    }

    static archive_script success() NOEXCEPT
    {
        constexpr auto success = system::chain::opcode::reserved_80;
        static_assert(system::chain::operation::is_success(success));
        return to_opcode(success);
    }

    system::data_slice data() const NOEXCEPT
    {
        return is_zero(inline_size_) ? borrowed_ :
            system::data_slice{ inline_.begin(),
                std::next(inline_.begin(), inline_size_) };
    }

private:
    static archive_script to_opcode(system::chain::opcode code) NOEXCEPT
    {
        archive_script out{};
        out.inline_.front() = to_value(code);
        out.inline_size_ = 1u;
        return out;
    }

    std::array<uint8_t, 25u> inline_{};
    uint8_t inline_size_{};
    system::data_slice borrowed_{};
};

/// A selected prefix of a serialized witness, with one optional borrowed
/// element appended. Projection creates only the mutable interpreter stack;
/// element bytes remain in their original storage.
class archive_witness final
{
public:
    DEFAULT_COPY_MOVE_DESTRUCT(archive_witness);

    constexpr archive_witness() NOEXCEPT = default;

    archive_witness(const system::chain::witness_view& witness,
        size_t elements, const system::data_slice& appended={}) NOEXCEPT
      : witness_(witness), elements_(elements), appended_(appended)
    {
        BC_ASSERT(witness_.is_valid() && elements_ <= witness_.elements());
    }

    bool is_push_size() const NOEXCEPT
    {
        auto element = witness_.begin();
        for (size_t index{}; index < elements_; ++index, ++element)
            if (element->size() > system::chain::max_push_data_size)
                return false;

        return appended_.empty() ||
            appended_.size() <= system::chain::max_push_data_size;
    }

    const system::chain::witness_view& source() const NOEXCEPT
    {
        return witness_;
    }

    template <typename Stack>
    Stack initial_stack() const NOEXCEPT
    {
        const auto append = !appended_.empty();
        Stack out(elements_ + to_int<size_t>(append));
        auto output = out.begin();
        auto element = witness_.begin();

        for (size_t index{}; index < elements_; ++index, ++element)
            *output++ = typename Stack::value_type{ *element };

        if (append)
            *output = typename Stack::value_type{ appended_ };

        return out;
    }

private:
    system::chain::witness_view witness_{};
    size_t elements_{};
    system::data_slice appended_{};
};

/// Program relationship over immutable archive bytes. The transaction and
/// its scoped archive access must outlive this object and its script views.
class BCN_API archive_program_source final
{
public:
    using transaction = archive_transaction;
    using input_iterator = size_t;
    using input_type = transaction::input;
    using script = system::chain::script_view;
    using script_handle = archive_script;
    using operation = system::chain::operation_view;
    using op_iterator = script::const_iterator;
    using witness = archive_witness;

    static input_iterator to_input(const transaction&, size_t index) NOEXCEPT
    {
        return index;
    }

    archive_program_source(const transaction& tx, input_iterator input)
        NOEXCEPT
      : tx_(tx), input_(input), script_handle_(tx.input_script(input)),
        script_(script_handle_.data()), input_witness_(tx.input_witness(input)),
        value_(max_uint64),
        version_(system::chain::script_version::unversioned), spender_(true)
    {
        BC_ASSERT(input_witness_.is_valid());
    }

    archive_program_source(const archive_program_source& other,
        const script_handle& script) NOEXCEPT
      : tx_(other.tx_), input_(other.input_), script_handle_(script),
        script_(script_handle_.data()), input_witness_(other.input_witness_),
        value_(other.value_), version_(other.version_), stack_(other.stack_),
        tapleaf_(other.tapleaf_)
    {
    }

    archive_program_source(const transaction& tx, input_iterator input,
        const script_handle& script, system::chain::script_version version,
        const witness& stack,
        const system::hash_cptr& tapleaf={}) NOEXCEPT
      : tx_(tx), input_(input), script_handle_(script),
        script_(script_handle_.data()), input_witness_(stack.source()),
        value_(tx.input_at(input).prevout_value), version_(version),
        stack_(stack), tapleaf_(tapleaf)
    {
        BC_ASSERT(input_witness_.is_valid());
    }

    const transaction& tx() const NOEXCEPT
    {
        return tx_;
    }

    const input_type& input() const NOEXCEPT
    {
        return tx_.input_at(input_);
    }

    const script& script_ref() const NOEXCEPT
    {
        return script_;
    }

    bool has_prevout() const NOEXCEPT
    {
        return !input().prevout_row.is_terminal();
    }

    script_handle prevout_script() const NOEXCEPT
    {
        BC_ASSERT(has_prevout());
        return script_handle{ tx_.prevout_script(input_) };
    }

    bool script_empty() const NOEXCEPT
    {
        return script_.empty();
    }

    bool witness_empty() const NOEXCEPT
    {
        return input_witness_.empty();
    }

    bool is_pay_to_script_hash(uint32_t active_flags) const NOEXCEPT
    {
        return script_.is_pay_to_script_hash(active_flags);
    }

    bool is_pay_to_witness(uint32_t active_flags) const NOEXCEPT
    {
        return script_.is_pay_to_witness(active_flags);
    }

    bool is_relaxed_push_pattern() const NOEXCEPT
    {
        return script_.is_relaxed_push_pattern();
    }

    bool is_nominal_push_pattern() const NOEXCEPT
    {
        return script_.is_nominal_push_pattern();
    }

    system::chain::script_version version(
        const script_handle& program) const NOEXCEPT
    {
        return script{ program.data() }.version();
    }

    script_handle to_script(const system::data_slice& data) const NOEXCEPT
    {
        return script_handle{ data };
    }

    system::code extract_segwit(script_handle& out_script,
        witness& out_stack, const script_handle& program) const NOEXCEPT
    {
        using namespace system;
        using namespace system::chain;
        const script program_view{ program.data() };
        BC_ASSERT(program_view.version() == script_version::segwit);
        const auto witness_program = program_view.witness_program();
        const auto elements = input_witness_.elements();
        out_stack = witness{ input_witness_, elements };

        switch (witness_program.size())
        {
            case short_hash_size:
                out_script = script_handle::to_pay_key_hash(witness_program);
                return elements == two ? system::error::script_success :
                    system::error::invalid_witness;

            case hash_size:
            {
                if (is_zero(elements))
                    return system::error::invalid_witness;

                const auto script = input_witness_.back();
                const auto hash = accumulator<sha256>::hash(script.size(),
                    script.data());
                out_script = script_handle{ script };
                out_stack = witness{ input_witness_, sub1(elements) };
                return witness_program == data_slice{ hash } ?
                    system::error::script_success :
                    system::error::invalid_witness;
            }

            default:
                return system::error::invalid_witness;
        }
    }

    system::code extract_taproot(system::hash_cptr& out_leaf,
        script_handle& out_script, witness& out_stack,
        const script_handle& program,
        const system::chain::signatures& capture) const NOEXCEPT
    {
        using namespace system;
        using namespace system::chain;
        const script program_view{ program.data() };
        BC_ASSERT(program_view.version() == script_version::taproot);
        const auto witness_program = program_view.witness_program();
        auto elements = input_witness_.elements();
        out_stack = witness{ input_witness_, zero };

        if (witness_program.size() != ec_xonly_size)
        {
            out_script = script_handle::success();
            return system::error::script_success;
        }

        if (!input_witness_.annex().empty())
            --elements;

        if (elements > one)
        {
            auto element = input_witness_.begin();
            std::advance(element, elements - two);
            const auto tapleaf = *element++;
            const auto control = *element;
            if (!tapscript::is_control(control))
                return system::error::invalid_witness;

            const auto version = bit_and(control.front(), tapscript_mask);
            const auto leaf = taproot::leaf_hash(version,
                script{ tapleaf });
            const auto& key = unsafe_array_cast<uint8_t, ec_xonly_size>(
                witness_program.data());
            constexpr auto key_begin = one;
            constexpr auto parity_mask = bit_not(tapscript_mask);
            const auto& internal = unsafe_array_cast<uint8_t, ec_xonly_size>(
                std::next(control.begin(), key_begin));
            const auto tweak = taproot::commitment_tweak(control, leaf);
            const auto parity = to_bool(bit_and(control.front(), parity_mask));
            if (capture.enabled && capture.commitment(internal, tweak, key,
                parity))
            {
                capture.batched.store(true, std::memory_order_relaxed);
            }
            else
            {
                if (capture.enabled)
                    capture.faulted.store(true, std::memory_order_relaxed);

                if (!schnorr::verify_commitment(internal, tweak, key, parity))
                    return system::error::invalid_commitment;
            }

            if (version != tapscript_version)
            {
                out_script = script_handle::success();
                return system::error::script_success;
            }

            out_leaf = to_shared(leaf);
            out_script = script_handle{ tapleaf };
            out_stack = witness{ input_witness_, elements - two };
            return system::error::script_success;
        }

        if (is_one(elements))
        {
            out_script = script_handle::checksig();
            out_stack = witness{ input_witness_, one, witness_program };
            return system::error::script_success;
        }

        return system::error::invalid_witness;
    }

    bool is_input_script() const NOEXCEPT
    {
        return spender_;
    }

    bool input_final() const NOEXCEPT
    {
        return input().sequence == system::chain::max_input_sequence;
    }

    uint32_t input_sequence() const NOEXCEPT
    {
        return input().sequence;
    }

    uint32_t transaction_version() const NOEXCEPT
    {
        return tx_.version();
    }

    uint32_t transaction_locktime() const NOEXCEPT
    {
        return tx_.locktime();
    }

    size_t witness_size() const NOEXCEPT
    {
        return input_witness_.size();
    }

    bool is_witness_push_size() const NOEXCEPT
    {
        return stack_.is_push_size();
    }

    template <typename Stack>
    Stack initial_stack() const NOEXCEPT
    {
        return stack_.template initial_stack<Stack>();
    }

    void set_subscript(const operation& op, size_t position) NOEXCEPT
    {
        BC_ASSERT(op.position() == position);
        offset_ = op.next_offset();
        separator_ = system::possible_narrow_and_sign_cast<uint32_t>(
            position);
    }

    template <typename Primary>
    void push_operation(Primary& primary, const operation& op) const NOEXCEPT
    {
        primary.emplace_chunk(op.data());
    }

    bool signature_hash(system::hash_digest& out, uint8_t sighash_flags,
        uint32_t active_flags) const NOEXCEPT
    {
        return generate(out, subscript(), sighash_flags, active_flags);
    }

    bool signature_hash(system::hash_digest& out,
        const system::data_slice& endorsement, uint8_t sighash_flags,
        uint32_t active_flags) const NOEXCEPT
    {
        return generate(out, subscript(endorsement, active_flags),
            sighash_flags, active_flags);
    }

    bool signature_hash(system::hash_digest& out,
        std::span<const system::data_slice> endorsements,
        uint8_t sighash_flags,
        uint32_t active_flags) const NOEXCEPT
    {
        return generate(out, subscript(endorsements, active_flags),
            sighash_flags, active_flags);
    }

    bool is_pay_public_key_pattern() const NOEXCEPT
    {
        return script_.is_pay_public_key_pattern();
    }

    bool is_pay_key_hash_pattern() const NOEXCEPT
    {
        return script_.is_pay_key_hash_pattern();
    }

    bool is_pay_multisig_standard_pattern() const NOEXCEPT
    {
        return script_.is_pay_multisig_standard_pattern();
    }

    bool is_pay_taproot_key_path_pattern() const NOEXCEPT
    {
        return script_.is_pay_taproot_key_path_pattern();
    }

    bool is_pay_tapscript_single_pattern() const NOEXCEPT
    {
        return script_.is_pay_tapscript_single_pattern();
    }

    bool is_pay_tapscript_timelock_pattern() const NOEXCEPT
    {
        return script_.is_pay_tapscript_timelock_pattern();
    }

    bool is_pay_tapscript_inscription_pattern() const NOEXCEPT
    {
        return script_.is_pay_tapscript_inscription_pattern();
    }

    system::chain::opcode extract_tapscript_threshold(size_t& min,
        size_t& max) const NOEXCEPT
    {
        return script_.extract_tapscript_threshold(min, max);
    }

    void log(const system::chain::signatures& capture) const NOEXCEPT
    {
        if (capture.log)
            capture.log(system::chain::script{ script_.data(), false });
    }

private:
    bool is_unstripped(uint32_t active_flags) const NOEXCEPT
    {
        using namespace system::chain;
        return system::chain::script::is_enabled(active_flags,
            flags::bip143_rule) &&
            version_ == script_version::segwit;
    }

    system::chain::script_subview subscript() const NOEXCEPT
    {
        return { script_, offset_ };
    }

    system::chain::script_subview subscript(
        const system::data_slice& endorsement,
        uint32_t active_flags) const NOEXCEPT
    {
        return is_unstripped(active_flags) ? subscript() :
            system::chain::script_subview{ script_, offset_, endorsement };
    }

    system::chain::script_subview subscript(
        std::span<const system::data_slice> endorsements,
        uint32_t active_flags) const NOEXCEPT
    {
        return is_unstripped(active_flags) ? subscript() :
            system::chain::script_subview{ script_, offset_, endorsements };
    }

    bool generate(system::hash_digest& out,
        const system::chain::script_subview& subscript, uint8_t sighash_flags,
        uint32_t active_flags) const NOEXCEPT
    {
        return tx_.signature_hash(out, input_, subscript, value_, tapleaf_,
            input_witness_.annex(), version_, sighash_flags, active_flags,
            separator_);
    }

    const transaction& tx_;
    const input_iterator input_;
    const script_handle script_handle_;
    const script script_;
    const system::chain::witness_view input_witness_;
    const uint64_t value_;
    const system::chain::script_version version_;
    const witness stack_{};
    const system::hash_cptr tapleaf_{};
    size_t offset_{};
    uint32_t separator_{ system::chain::default_separators };
    const bool spender_{};
};

} // namespace node
} // namespace libbitcoin

#endif
