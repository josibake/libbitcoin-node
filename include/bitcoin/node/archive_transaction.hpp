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
#ifndef LIBBITCOIN_NODE_ARCHIVE_TRANSACTION_HPP
#define LIBBITCOIN_NODE_ARCHIVE_TRANSACTION_HPP

#include <optional>
#include <bitcoin/node/define.hpp>

namespace libbitcoin {
namespace node {

/// Allocation-free validation view over one transaction in an archive frame.
/// The frame and its scoped access must outlive this object. This object is
/// thread unsafe, matching chain::transaction's lazy signature-hash caches.
class BCN_API archive_transaction final
{
public:
    using frame = query::block_frame;
    using access = query::block_access;
    using transaction = frame::transaction;
    using input = frame::input;
    using output = frame::output;

    DELETE_COPY_MOVE(archive_transaction);

    archive_transaction(const frame& block, const access& bytes,
        size_t index) NOEXCEPT;
    ~archive_transaction() = default;

    explicit operator bool() const NOEXCEPT;

    size_t inputs() const NOEXCEPT;
    size_t outputs() const NOEXCEPT;
    uint32_t version() const NOEXCEPT;
    uint32_t locktime() const NOEXCEPT;
    const input& input_at(size_t index) const NOEXCEPT;
    const output& output_at(size_t index) const NOEXCEPT;
    system::data_slice input_script(size_t index) const NOEXCEPT;
    system::data_slice input_witness(size_t index) const NOEXCEPT;
    system::data_slice prevout_script(size_t index) const NOEXCEPT;

    system::code connect(const system::chain::context& ctx,
        const system::chain::signatures& capture) const NOEXCEPT;
    system::code connect(const system::chain::context& ctx) const NOEXCEPT;

    bool signature_hash(system::hash_digest& out, size_t input,
        const system::chain::script_subview& subscript, uint64_t value,
        const system::hash_cptr& tapleaf, const system::data_slice& annex,
        system::chain::script_version version, uint8_t sighash_flags,
        uint32_t active_flags,
        uint32_t separator=system::chain::default_separators) const NOEXCEPT;

private:
    struct base_cache
    {
        system::hash_digest points{};
        system::hash_digest sequences{};
        system::hash_digest outputs{};
    };

    struct prevout_cache
    {
        system::hash_digest amounts{};
        system::hash_digest scripts{};
    };

    class sighash_source final
    {
    public:
        sighash_source(const archive_transaction& tx, size_t input,
            const system::data_slice& annex) NOEXCEPT;

        bool is_coinbase() const NOEXCEPT;
        size_t inputs() const NOEXCEPT;
        size_t outputs() const NOEXCEPT;
        uint32_t version() const NOEXCEPT;
        uint32_t locktime() const NOEXCEPT;
        uint32_t input_index() const NOEXCEPT;
        uint32_t sequence(size_t input) const NOEXCEPT;
        void write_point(system::writer& sink, size_t input) const NOEXCEPT;
        void write_output(system::writer& sink, size_t output) const NOEXCEPT;
        bool has_prevout() const NOEXCEPT;
        void write_prevout_script(system::writer& sink) const NOEXCEPT;
        bool has_annex() const NOEXCEPT;
        system::hash_digest annex_hash() const NOEXCEPT;

        const system::hash_digest& double_hash_points() const NOEXCEPT;
        const system::hash_digest& double_hash_sequences() const NOEXCEPT;
        const system::hash_digest& double_hash_outputs() const NOEXCEPT;
        system::hash_digest double_hash_output(size_t output) const NOEXCEPT;

        const system::hash_digest& single_hash_points() const NOEXCEPT;
        const system::hash_digest& single_hash_amounts() const NOEXCEPT;
        const system::hash_digest& single_hash_scripts() const NOEXCEPT;
        const system::hash_digest& single_hash_sequences() const NOEXCEPT;
        const system::hash_digest& single_hash_outputs() const NOEXCEPT;
        system::hash_digest single_hash_output(size_t output) const NOEXCEPT;

    private:
        const archive_transaction& tx_;
        size_t input_;
        system::data_slice annex_;
    };

    static bool contains(size_t begin, size_t count, size_t size) NOEXCEPT;

    bool is_coinbase() const NOEXCEPT;
    bool has_prevout(size_t input) const NOEXCEPT;
    bool has_prevouts() const NOEXCEPT;
    system::code connect_input(const system::chain::context& ctx,
        size_t input, const system::chain::signatures& capture) const NOEXCEPT;
    static void write_script(system::writer& sink,
        const system::data_slice& script) NOEXCEPT;
    void write_point(system::writer& sink, size_t input) const NOEXCEPT;
    void write_output(system::writer& sink, size_t output) const NOEXCEPT;
    void write_prevout_script(system::writer& sink,
        size_t input) const NOEXCEPT;

    const base_cache& single_cache() const NOEXCEPT;
    const base_cache& double_cache() const NOEXCEPT;
    const prevout_cache& prevouts_cache() const NOEXCEPT;
    system::hash_digest single_hash_output(size_t output) const NOEXCEPT;
    system::hash_digest double_hash_output(size_t output) const NOEXCEPT;

    const frame& block_;
    const access& bytes_;
    const transaction* tx_;
    mutable std::optional<base_cache> single_{};
    mutable std::optional<base_cache> double_{};
    mutable std::optional<prevout_cache> prevouts_{};
};

} // namespace node
} // namespace libbitcoin

#endif
