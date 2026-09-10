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
#include "../test.hpp"

#include <atomic>
#include <thread>

BOOST_AUTO_TEST_SUITE(chaser_validate_tests)

class chaser_validate_accessor
  : public chaser_validate
{
public:
    using turnstile = chaser_validate::capture_turnstile;
};

BOOST_AUTO_TEST_CASE(capture_turnstile__open_epoch__admits_writer)
{
    chaser_validate_accessor::turnstile turnstile{};

    BOOST_REQUIRE(turnstile.try_enter());
    BOOST_CHECK(!turnstile.drained());
    turnstile.exit();
    BOOST_CHECK(turnstile.drained());
}

BOOST_AUTO_TEST_CASE(capture_turnstile__drain__exclusive_and_blocks_admission)
{
    chaser_validate_accessor::turnstile turnstile{};

    BOOST_REQUIRE(turnstile.begin_drain());
    BOOST_CHECK(turnstile.drained());
    BOOST_CHECK(!turnstile.begin_drain());
    BOOST_CHECK(!turnstile.try_enter());
    BOOST_CHECK(turnstile.drained());

    turnstile.end_drain();
    BOOST_REQUIRE(turnstile.try_enter());
    turnstile.exit();
}

BOOST_AUTO_TEST_CASE(capture_turnstile__active_writer__must_exit_before_drain)
{
    chaser_validate_accessor::turnstile turnstile{};

    BOOST_REQUIRE(turnstile.try_enter());
    BOOST_REQUIRE(turnstile.begin_drain());
    BOOST_CHECK(!turnstile.drained());

    turnstile.exit();
    BOOST_CHECK(turnstile.drained());
    BOOST_CHECK(!turnstile.try_enter());

    turnstile.end_drain();
}

BOOST_AUTO_TEST_CASE(capture_turnstile__waiting_writer__enters_next_epoch)
{
    chaser_validate_accessor::turnstile turnstile{};
    std::atomic_bool started{};
    std::atomic_bool returned{};
    std::atomic_bool entered{};

    // Hold one writer in the old epoch, then close admission.
    BOOST_REQUIRE(turnstile.try_enter());
    BOOST_REQUIRE(turnstile.begin_drain());

    std::thread writer([&]() NOEXCEPT
    {
        started.store(true);
        started.notify_one();
        turnstile.wait_drain();
        returned.store(true);
        entered.store(turnstile.try_enter());
        if (entered.load())
            turnstile.exit();
    });

    started.wait(false);
    BOOST_CHECK(!returned.load());
    BOOST_CHECK(!turnstile.drained());

    // Quiescing the old epoch does not itself reopen admission.
    turnstile.exit();
    BOOST_CHECK(turnstile.drained());
    BOOST_CHECK(!returned.load());

    // Reopening wakes the waiter, which joins and leaves the next epoch.
    turnstile.end_drain();
    writer.join();
    BOOST_CHECK(returned.load());
    BOOST_CHECK(entered.load());
    BOOST_CHECK(turnstile.drained());
}

BOOST_AUTO_TEST_CASE(capture_turnstile__waiting_writer__close_skips_next_epoch)
{
    chaser_validate_accessor::turnstile turnstile{};
    std::atomic_bool started{};
    std::atomic_bool closed{};
    std::atomic_bool returned{};
    std::atomic_bool entered{};

    BOOST_REQUIRE(turnstile.begin_drain());

    std::thread writer([&]() NOEXCEPT
    {
        started.store(true);
        started.notify_one();
        turnstile.wait_drain();
        returned.store(true);

        // Mirrors enter_capture(): shutdown is observed before attempting to
        // join the reopened writer epoch.
        if (closed.load())
            return;

        entered.store(turnstile.try_enter());
        if (entered.load())
            turnstile.exit();
    });

    started.wait(false);
    BOOST_CHECK(!returned.load());

    // A drain owner reopens on close so parked captures can observe shutdown.
    closed.store(true);
    turnstile.end_drain();
    writer.join();

    BOOST_CHECK(returned.load());
    BOOST_CHECK(!entered.load());
    BOOST_CHECK(turnstile.drained());
}

BOOST_AUTO_TEST_SUITE_END()
