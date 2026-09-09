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

BOOST_AUTO_TEST_SUITE_END()
