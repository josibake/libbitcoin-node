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
#include <bitcoin/node/chasers/chaser_validate.hpp>

#include <shared_mutex>
#include <bitcoin/node/archive_transaction.hpp>
#include <bitcoin/node/define.hpp>

namespace libbitcoin {
namespace node {

using namespace system;
using namespace database;

// Parallel execution path (concurrent by block).
// ----------------------------------------------------------------------------

void chaser_validate::validate_block(const header_link& link,
    bool bypass) NOEXCEPT
{
    if (closed())
        return;

    code ec{};
    chain::context ctx{};
    bool batched{}, capturing{};
    auto& query = archive();

    // TODO: implement allocator parameter resulting in full allocation to
    // shared_ptr<block>, to optimize deallocate (12% of milestone/filter).
    const auto block = query.get_block(link, node_witness_);

    if (!block)
    {
        ec = error::validate2;
    }
    else if (!query.get_context(ctx, link))
    {
        ec = error::validate3;
    }
    else if ((ec = populate(bypass, *block, ctx)))
    {
        if (!query.set_block_unconfirmable(link))
            ec = error::validate4;
    }
    else if ((ec = validate(batched, capturing, bypass, *block, link,
        ctx)))
    {
        if (!node::error::error_category::contains(ec) &&
            !query.set_block_unconfirmable(link))
            ec = error::validate5;
    }

    --validate_backlog_;
    complete_block(ec, link, ctx.height, bypass, batched, capturing);
}

// helpers
// ----------------------------------------------------------------------------

code chaser_validate::populate(bool bypass, const chain::block& block,
    const chain::context& ctx) NOEXCEPT
{
    const auto& query = archive();

    if (bypass)
    {
        // Populating for filters only (no validation metadata required).
        block.populate(ctx);
        if (!query.populate_without_metadata(block))
            return system::error::missing_previous_output;
    }
    else
    {
        // Internal maturity and time locks are verified here because they are
        // the only necessary confirmation checks for internal spends.
        if (const auto ec = block.populate(ctx))
            return ec;

        // Metadata identifies internal spends allowing confirmation bypass.
        if (!query.populate_with_metadata(block))
            return system::error::missing_previous_output;
    }
    
    return error::success;
}

code chaser_validate::validate(bool& batched, bool& capturing, bool bypass,
    const chain::block& block, const header_link& link,
    const chain::context& ctx) NOEXCEPT
{
    auto& query = archive();

    if (!bypass)
    {
        code ec{};
        if (((ec = block.check(false))) || ((ec = block.check(ctx, false))))
            return ec;

        if ((ec = block.accept(ctx, subsidy_interval_, initial_subsidy_)))
            return ec;

        const auto frame = query.get_block_frame(link);
        if (!frame || frame.transactions().size() != block.transactions())
            return error::validate6;

        // Initialize deferred capture (appends to this thread's accumulators).
        const auto capture = get_capture(link);
        capturing = capture.enabled;

        {
            // Archive slices are valid only within this access scope. No
            // database operation may run until all interpreters are gone.
            auto access = query.get_block_access(frame);
            if (!access)
            {
                ec = error::validate6;
            }
            else
            {
                for (size_t index{ one };
                    index < frame.transactions().size(); ++index)
                {
                    const archive_transaction tx{ frame, access, index };
                    if (!tx)
                    {
                        ec = error::validate6;
                        break;
                    }

                    if ((ec = tx.connect(ctx, capture)))
                        break;
                }
            }
        }

        // At least one deferred check was captured (batch completion).
        batched = capture.batched;

        if (capturing && (ec || !batched))
            clear_capture();

        if (ec)
            return ec;

        // Prevouts optimize confirmation.
        if (!query.set_prevouts(link, block))
        {
            if (batched)
                clear_capture();

            return error::validate7;
        }
    }

    if (!query.set_filter_body(link, block))
    {
        if (batched)
            clear_capture();

        return error::validate8;
    }

    if ((ctx.height >= silent_start_height_) &&
        !query.set_silent(link, block))
    {
        if (batched)
            clear_capture();

        return error::validate9;
    }

    // Publish deferred rows and prevalid only after all per-block metadata.
    // The commit epoch is mutually exclusive with batch verification.
    if (capturing && batched)
    {
        if (const auto ec = commit_capture(batched, link))
            return ec;
    }

    // Defer block state change when batched.
    // Valid must be set after set_prevouts, set_filter_body, and set_silent.
    if (!batched && !bypass && !query.set_block_valid(link))
        return error::validate10;

    return error::success;
}

} // namespace node
} // namespace libbitcoin
