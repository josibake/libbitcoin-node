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

#include <array>
#include <span>
#include <bitcoin/node/archive_transaction.hpp>
#include <bitcoin/node/define.hpp>

namespace libbitcoin {
namespace node {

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
    using script_handle = script;
    using operation = system::chain::operation_view;
    using op_iterator = script::const_iterator;
    using witness = archive_witness;

    archive_program_source(const transaction& tx, input_iterator input)
        NOEXCEPT
      : tx_(tx), input_(input), script_(tx.input_script(input)),
        value_(max_uint64),
        version_(system::chain::script_version::unversioned), spender_(true)
    {
    }

    archive_program_source(const archive_program_source& other,
        const script_handle& script) NOEXCEPT
      : tx_(other.tx_), input_(other.input_), script_(script),
        value_(other.value_), version_(other.version_),
        witness_(other.witness_), tapleaf_(other.tapleaf_)
    {
    }

    archive_program_source(const transaction& tx, input_iterator input,
        const script_handle& script, system::chain::script_version version,
        const witness& witness,
        const system::hash_cptr& tapleaf={}) NOEXCEPT
      : tx_(tx), input_(input), script_(script),
        value_(tx.input_at(input).prevout_value), version_(version),
        witness_(witness), tapleaf_(tapleaf)
    {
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
        return tx_.input_witness(input_).size();
    }

    bool is_witness_push_size() const NOEXCEPT
    {
        return witness_.is_push_size();
    }

    template <typename Stack>
    Stack initial_stack() const NOEXCEPT
    {
        return witness_.template initial_stack<Stack>();
    }

    void set_subscript(size_t position) NOEXCEPT
    {
        for (auto op = script_.begin(); op != script_.end(); ++op)
        {
            if (op->position() != position)
                continue;

            offset_ = op->next_offset();
            separator_ = system::possible_narrow_and_sign_cast<uint32_t>(
                position);
            return;
        }

        BC_ASSERT_MSG(false, "code separator position out of range");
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
        const system::chunk_xptr& endorsement, uint8_t sighash_flags,
        uint32_t active_flags) const NOEXCEPT
    {
        return generate(out, subscript(system::data_slice{ *endorsement },
            active_flags), sighash_flags, active_flags);
    }

    bool signature_hash(system::hash_digest& out,
        const system::chunk_xptrs& endorsements, uint8_t sighash_flags,
        uint32_t active_flags) const NOEXCEPT
    {
        using namespace system;
        using namespace system::chain;
        std::array<data_slice, max_multisig_public_keys> slices{};
        if (endorsements.size() > slices.size())
            return false;

        auto slice = slices.begin();
        for (const auto& endorsement: endorsements)
            *slice++ = data_slice{ *endorsement };

        return generate(out, subscript(std::span<const data_slice>{
            slices.data(), endorsements.size() }, active_flags),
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
            version_, sighash_flags, active_flags, separator_);
    }

    const transaction& tx_;
    const input_iterator input_;
    const script script_;
    const uint64_t value_;
    const system::chain::script_version version_;
    const witness witness_{};
    const system::hash_cptr tapleaf_{};
    size_t offset_{};
    uint32_t separator_{ system::chain::default_separators };
    const bool spender_{};
};

} // namespace node
} // namespace libbitcoin

#endif
