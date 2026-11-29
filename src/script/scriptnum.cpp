// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2018 The Bitcoin Core developers
// Copyright (c) 2018-2021 The Sora neko developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/scriptnum.h>
#include <uint256.h>
#include <stdexcept>

//
// CScriptNum
//

namespace {

class scriptnum_error : public std::runtime_error
{
public:
    explicit scriptnum_error(const std::string &str) : std::runtime_error(str) {}
};

} // namespace

CScriptNum::CScriptNum(const script_vector &vch, bool fRequireMinimal,
                                const size_t nMaxNumSize /*= nDefaultMaxNumSize*/)
{
    if (vch.size() > nMaxNumSize)
        throw scriptnum_error("script number overflow");

    if (fRequireMinimal && vch.size() > 0) {
        // Check that the number is encoded with the minimum possible
        // number of bytes.
        //
        // If the most-significant-byte - excluding the sign bit - is zero
        // then we're not minimal. Note how this test also rejects the
        // negative-zero encoding, 0x80.
        if ((vch.back() & 0x7f) == 0) {
            // One exception: if there's more than one byte and the most
            // significant bit of the second-most-significant-byte is set
            // it would conflict with the sign bit. An example of this case
            // is +-255, which encode to 0xff00 and 0xff80 respectively.
            // (big-endian).
            if (vch.size() <= 1 || (vch[vch.size() - 2] & 0x80) == 0)
                throw scriptnum_error("non-minimally encoded script number");
        }
    }
    m_value = unserialize(vch);
}

int32_t CScriptNum::getint() const {
    if (m_value > std::numeric_limits<int>::max())
        return std::numeric_limits<int>::max();
    else if (m_value < std::numeric_limits<int>::min())
        return std::numeric_limits<int>::min();
    return m_value;
}

uint32_t CScriptNum::getuint() const {
    int32_t n = getint();
    if(n < 0) n *= -1;
    return n;
}

int64_t CScriptNum::getint64() const {
    return m_value;
}

CScriptNum::script_vector CScriptNum::getvch() const {
    return std::move(serialize(m_value));
}

CScriptNum::script_vector CScriptNum::serialize(const int64_t &value) {
    if(value == 0)
        return script_vector();

    script_vector result;
    const bool neg = value < 0;
    uint64_t absvalue = neg ? -value : value;

    while(absvalue)
    {
        result.push_back(absvalue & 0xff);
        absvalue >>= 8;
    }

    // - If the most significant byte is >= 0x80 and the value is positive, push a
    // new zero-byte to make the significant byte < 0x80 again.
    // - If the most significant byte is >= 0x80 and the value is negative, push a
    // new 0x80 byte that will be popped off when converting to an integral.
    // - If the most significant byte is < 0x80 and the value is negative, add
    // 0x80 to it, since it will be subtracted and interpreted as a negative when
    // converting to an integral.
    if (result.back() & 0x80)
        result.push_back(neg ? 0x80 : 0);
    else if (neg)
        result.back() |= 0x80;

    return std::move(result);
}

int64_t CScriptNum::unserialize(const script_vector &vch) {
    if (vch.empty())
        return 0;

    int64_t result = 0;
    for (size_t i = 0; i != vch.size(); ++i)
        result |= static_cast<int64_t>(vch[i]) << 8*i;

    // If the input vector's most significant byte is 0x80, remove it from
    // the result's msb and return a negative.
    if (vch.back() & 0x80)
        return -((int64_t)(result & ~(0x80ULL << (8 * (vch.size() - 1)))));

    return result;
}
