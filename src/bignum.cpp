// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2018-2026 The SorachanCoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bignum.h>

///// CBigNum

CBigNum::CBigNum() {
    ::BN_init(this);
}

CBigNum::~CBigNum() {
    ::BN_clear_free(this);
}

CBigNum::CBigNum(int8_t  n)  { ::BN_init(this); if (n >= 0) {setuint32(n);} else {setint64(n);} }
CBigNum::CBigNum(int16_t n)  { ::BN_init(this); if (n >= 0) {setuint32(n);} else {setint64(n);} }
CBigNum::CBigNum(int32_t n)  { ::BN_init(this); if (n >= 0) {setuint32(n);} else {setint64(n);} }
CBigNum::CBigNum(int64_t n)  { ::BN_init(this); if (n >= 0) {setuint64(n);} else {setint64(n);} }

CBigNum::CBigNum(uint8_t  n) { ::BN_init(this); setuint32(n); }
CBigNum::CBigNum(uint16_t n) { ::BN_init(this); setuint32(n); }
CBigNum::CBigNum(uint32_t n) { ::BN_init(this); setuint32(n); }
CBigNum::CBigNum(uint64_t n) { ::BN_init(this); setuint64(n); }

CBigNum::CBigNum(uint256 n) { BN_init(this); setuint256(n); }

CBigNum::CBigNum(const bignum_vector &vch) {
    ::BN_init(this);
    setvch(vch);
}

void CBigNum::setuint32(uint32_t n) {
    ::BN_set_word(this, n);
}

void CBigNum::setint64(int64_t sn) {
    uint8_t pch[sizeof(sn) + 6];
    uint8_t *p = pch + 4;
    bool fNegative;
    uint64_t n;

    if (sn < (int64_t)0) {
        // Since the minimum signed integer cannot be represented as positive so long as its type is signed,
        // and it's not well-defined what happens if you make it unsigned before negating it,
        // we instead increment the negative integer by 1, convert it, then increment the (now positive) unsigned integer by 1 to compensate
        n = -(sn + 1);
        ++n;
        fNegative = true;
    } else {
        n = sn;
        fNegative = false;
    }

    bool fLeadingZeroes = true;
    for (int i = 0; i < 8; ++i)
    {
        uint8_t c = (n >> 56) & 0xff;
        n <<= 8;
        if (fLeadingZeroes) {
            if (c == 0) {
                continue;
            }

            if (c & 0x80) {
                *p++ = (fNegative ? 0x80 : 0);
            } else if (fNegative) {
                c |= 0x80;
            }

            fLeadingZeroes = false;
        }
        *p++ = c;
    }

    uint32_t nSize = (uint32_t) (p - (pch + 4));
    pch[0] = (nSize >> 24) & 0xff;
    pch[1] = (nSize >> 16) & 0xff;
    pch[2] = (nSize >> 8) & 0xff;
    pch[3] = (nSize) & 0xff;

    ::BN_mpi2bn(pch, (int)(p - pch), this);
}

void CBigNum::setuint64(uint64_t n) { // Use BN_set_word if word size is sufficient for uint64_t
    // supress msvc C4127: conditional expression is constant
    auto check = [](bool value) { return value; };

    if (check(sizeof(n) <= sizeof(BN_ULONG))) {
        ::BN_set_word(this, (BN_ULONG)n);
        return;
    }

    uint8_t pch[sizeof(n) + 6] = { 0 };
    uint8_t *p = pch + 4;
    bool fLeadingZeroes = true;
    for (int i = 0; i < 8; i++)
    {
        uint8_t c = (n >> 56) & 0xff;
        n <<= 8;
        if (fLeadingZeroes) {
            if (c == 0) {
                continue;
            }
            if (c & 0x80) {
                *p++ = 0;
            }
            fLeadingZeroes = false;
        }
        *p++ = c;
    }

    uint32_t nSize = (uint32_t) (p - (pch + 4));
    pch[0] = (nSize >> 24) & 0xff;
    pch[1] = (nSize >> 16) & 0xff;
    pch[2] = (nSize >> 8) & 0xff;
    pch[3] = (nSize) & 0xff;
    ::BN_mpi2bn(pch, (int)(p - pch), this);
}

template <typename HASH>
void CBigNum::setuint(HASH n) {
    uint8_t pch[sizeof(n) + 6] = { 0 };
    uint8_t* p = pch + 4;
    bool fLeadingZeroes = true;
    uint8_t* pbegin = (uint8_t *)&n;
    uint8_t* psrc = pbegin + sizeof(n);
    while (psrc != pbegin)
    {
        uint8_t c = *(--psrc);
        if (fLeadingZeroes) {
            if (c == 0) {
                continue;
            }
            if (c & 0x80) {
                *p++ = 0;
            }
            fLeadingZeroes = false;
        }
        *p++ = c;
    }

    uint32_t nSize = (uint32_t) (p - (pch + 4));
    pch[0] = (nSize >> 24) & 0xff;
    pch[1] = (nSize >> 16) & 0xff;
    pch[2] = (nSize >> 8) & 0xff;
    pch[3] = (nSize >> 0) & 0xff;
    ::BN_mpi2bn(pch, (int) (p - pch), this);
}

void CBigNum::setuint160(uint160 n) {
    setuint<uint160>(n);
}

void CBigNum::setuint256(uint256 n) {
    setuint<uint256>(n);
}

template <typename HASH>
HASH CBigNum::getuint() const {
    unsigned int nSize = ::BN_bn2mpi(this, nullptr);
    if (nSize < 4) {
        return 0;
    }

    std::vector<uint8_t> vch(nSize);
    ::BN_bn2mpi(this, &vch[0]);
    if (vch.size() > 4) {
        vch[4] &= 0x7f;
    }

    HASH n = 0;
    for (size_t i = 0, j = vch.size() - 1; i < sizeof(n) && j >= 4; i++, j--)
    {
        ((uint8_t *)&n)[i] = vch[j];
    }
    return n;
}

uint64_t CBigNum::getuint64() const {
    return getuint<uint64_t>();
}

uint160 CBigNum::getuint160() const {
    return getuint<uint160>();
}

uint256 CBigNum::getuint256() const {
    return getuint<uint256>();
}

uint32_t CBigNum::getuint32() const {
    return ::BN_get_word(this);
}

int32_t CBigNum::getint32() const {
    uint64_t n = ::BN_get_word(this);
    if (! BN_is_negative(this)) {
        return (n > (uint64_t)std::numeric_limits<int32_t>::max() ? std::numeric_limits<int32_t>::max() : (int32_t)n);
    } else {
        return (n > (uint64_t)std::numeric_limits<int32_t>::max() ? std::numeric_limits<int32_t>::min() : -(int32_t)n);
    }
}

void CBigNum::setBytes(const std::vector<uint8_t>& vchBytes) {
    ::BN_bin2bn(&vchBytes[0], (int)vchBytes.size(), this);
}

std::vector<uint8_t> CBigNum::getBytes() const {
    int nBytes = BN_num_bytes(this);
    std::vector<uint8_t> vchBytes(nBytes);
    ::BN_bn2bin(this, &vchBytes[0]);
    return vchBytes;
}

void CBigNum::setvch(const bignum_vector &vch) {
    bignum_vector vch2(vch.size() + 4);
    uint32_t nSize = (uint32_t) vch.size();

    // BIGNUM's byte stream format expects 4 bytes of
    // big endian size data info at the front
    vch2[0] = (nSize >> 24) & 0xff;
    vch2[1] = (nSize >> 16) & 0xff;
    vch2[2] = (nSize >> 8) & 0xff;
    vch2[3] = (nSize >> 0) & 0xff;

    // swap data to big endian
    std::reverse_copy(vch.begin(), vch.end(), vch2.begin() + 4);
    ::BN_mpi2bn(&vch2[0], (int) vch2.size(), this);
}

bignum_vector CBigNum::getvch() const {
    unsigned int nSize = ::BN_bn2mpi(this, nullptr);
    if (nSize <= 4) {
        return bignum_vector();
    }

    bignum_vector vch(nSize);
    ::BN_bn2mpi(this, &vch[0]);
    vch.erase(vch.begin(), vch.begin() + 4);
    std::reverse(vch.begin(), vch.end());
    return vch;
}

CBigNum &CBigNum::SetCompact(uint32_t nCompact) {
    uint32_t nSize = nCompact >> 24;
    std::vector<uint8_t> vch(4 + nSize);
    vch[3] = nSize;

    if (nSize >= 1) { vch[4] = (nCompact >> 16) & 0xff; }
    if (nSize >= 2) { vch[5] = (nCompact >> 8) & 0xff; }
    if (nSize >= 3) { vch[6] = (nCompact >> 0) & 0xff; }
    ::BN_mpi2bn(&vch[0], (int) vch.size(), this);
    return *this;
}

uint32_t CBigNum::GetCompact() const {
    uint32_t nSize = ::BN_bn2mpi(this, nullptr);
    std::vector<uint8_t> vch(nSize);
    nSize -= 4;
    ::BN_bn2mpi(this, &vch[0]);
    uint32_t nCompact = nSize << 24;

    if (nSize >= 1) { nCompact |= (vch[4] << 16); }
    if (nSize >= 2) { nCompact |= (vch[5] << 8); }
    if (nSize >= 3) { nCompact |= (vch[6] << 0); }
    return nCompact;
}

void CBigNum::SetHex(const std::string &str) {
    // skip space and 0x
    const char *psz = str.c_str();
    while (::isspace(*psz))
    {
        psz++;
    }

    bool fNegative = false;
    if (*psz == '-') {
        fNegative = true;
        psz++;
    }
    if (psz[0] == '0' && tolower(psz[1]) == 'x') {
        psz += 2;
    }
    while (::isspace(*psz))
    {
        psz++;
    }

    // hex string to bignum
    static const signed char phexdigit[256] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,1,2,3,4,5,6,7,8,9,0,0,0,0,0,0, 0,0xa,0xb,0xc,0xd,0xe,0xf,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0xa,0xb,0xc,0xd,0xe,0xf,0,0,0,0,0,0,0,0,0 };
    *this = 0;
    while (::isxdigit(*psz))
    {
        *this <<= 4;
        int n = phexdigit[(uint8_t)*psz++];
        *this += n;
    }
    if (fNegative) {
        *this = 0 - *this;
    }
}

std::string CBigNum::ToString(int nBase/*=10*/) const { // nBase F10 is Decimal. 16 is Hex.
    CBigNum bnBase = nBase;
    CBigNum bn0 = 0;
    std::string str;
    CBigNum bn = *this;
    if(bn < 0)
        bn = -bn;
    CBigNum dv;
    CBigNum rem;
    if (bn == bn0) {
        return "0";
    }

    while (bn > bn0)
    {
        GetDivMod(bn, bnBase, dv, rem);

        bn = dv;
        uint32_t c = rem.getuint32();
        str += "0123456789abcdef"[c];
    }
    if (IsNegative(*this)) {
        str += "-";
    }

    std::reverse(str.begin(), str.end());
    return str;
}

std::string CBigNum::GetHex() const {
    return ToString(16);
}

bool CBigNum::isOne() const {
    return BN_is_one(this);
}

bool CBigNum::operator!() const {
    return BN_is_zero(this);
}

CBigNum& CBigNum::operator+=(const CBigNum &b) {
    ::BN_add(this, this, &b);
    return *this;
}

CBigNum &CBigNum::operator-=(const CBigNum &b) {
    *this = *this - b;
    return *this;
}

CBigNum &CBigNum::operator*=(const CBigNum &b) {
    CAutoBN_CTX pctx;
    ::BN_mul(this, this, &b, pctx);
    return *this;
}

CBigNum &CBigNum::operator/=(const CBigNum &b) {
    *this = *this / b;
    return *this;
}

CBigNum &CBigNum::operator%=(const CBigNum &b) {
    *this = *this % b;
    return *this;
}

CBigNum &CBigNum::operator<<=(unsigned int shift) {
    ::BN_lshift(this, this, shift);
    return *this;
}

CBigNum &CBigNum::operator>>=(unsigned int shift) {
    // Note: BN_rshift segfaults on 64-bit if 2^shift is greater than the number
    // if built on ubuntu 9.04 or 9.10, probably depends on version of OpenSSL
    CBigNum a = 1;
    a <<= shift;
    if (::BN_cmp(&a, this) > 0) {
        *this = 0;
        return *this;
    }

    ::BN_rshift(this, this, shift);
    return *this;
}

CBigNum &CBigNum::operator++() {
    ::BN_add(this, this, BN_value_one());
    return *this;
}

const CBigNum CBigNum::operator++(int) {
    const CBigNum ret = *this;
    ++(*this);
    return ret;
}

CBigNum& CBigNum::operator--() {
    CBigNum r;
    ::BN_sub(&r, this, BN_value_one());
    *this = r;
    return *this;
}

const CBigNum CBigNum::operator--(int) {
    const CBigNum ret = *this;
    --(*this);
    return ret;
}

bool CBigNum::IsNegative(const CBigNum &a) {
    return BN_is_negative(&a);
}

void CBigNum::GetDivMod(const CBigNum &a, const CBigNum &b, CBigNum &div, CBigNum &mod) { // div and mod
    CAutoBN_CTX pctx;
    ::BN_div(&div, &mod, &a, &b, pctx);
}

///// CBigNum operator

const CBigNum operator-(const CBigNum &a, const CBigNum &b) { // c = a - b
    CBigNum r;
    ::BN_sub(&r, &a, &b);
    return r;
}

const CBigNum operator+(const CBigNum &a, const CBigNum &b) { // c = a + b
    CBigNum r;
    ::BN_add(&r, &a, &b);
    return r;
}

const CBigNum operator-(const CBigNum &a) { // c = -a
    CBigNum r(a);
    ::BN_set_negative(&r, !BN_is_negative(&r));
    return r;
}

const CBigNum operator*(const CBigNum &a, const CBigNum &b) { // c = a * b
    CAutoBN_CTX pctx;
    CBigNum r;
    ::BN_mul(&r, &a, &b, pctx);
    return r;
}

const CBigNum operator/(const CBigNum &a, const CBigNum &b) { // c = a / b
    CAutoBN_CTX pctx;
    CBigNum r;
    ::BN_div(&r, nullptr, &a, &b, pctx);
    return r;
}

const CBigNum operator%(const CBigNum &a, const CBigNum &b) { // c = a % b
    CAutoBN_CTX pctx;
    CBigNum r;
    ::BN_nnmod(&r, &a, &b, pctx);
    return r;
}

const CBigNum operator<<(const CBigNum &a, unsigned int shift) { // c = a << shift
    CBigNum r;
    ::BN_lshift(&r, &a, shift);
    return r;
}

const CBigNum operator>>(const CBigNum &a, unsigned int shift) { // c = a >> shift
    CBigNum r = a;
    r >>= shift;
    return r;
}

bool operator==(const CBigNum &a, const CBigNum &b) {
    return (::BN_cmp(&a, &b) == 0);
}

bool operator!=(const CBigNum &a, const CBigNum &b) {
    return (::BN_cmp(&a, &b) != 0);
}

bool operator<=(const CBigNum &a, const CBigNum &b) {
    return (::BN_cmp(&a, &b) <= 0);
}

bool operator>=(const CBigNum &a, const CBigNum &b) {
    return (::BN_cmp(&a, &b) >= 0);
}

bool operator<(const CBigNum &a, const CBigNum &b)  {
    return (::BN_cmp(&a, &b) < 0);
}

bool operator>(const CBigNum &a, const CBigNum &b)  {
    return (::BN_cmp(&a, &b) > 0);
}

///// CBigNum template

template uint160 CBigNum::getuint<uint160>() const;
template uint256 CBigNum::getuint<uint256>() const;

///// CStakeNum

/** under development

CStakeNum::CStakeNum() {}

CStakeNum::~CStakeNum() {}

CStakeNum::CStakeNum(int8_t  n)  { bn_ = n; }
CStakeNum::CStakeNum(int16_t n)  { bn_ = n; }
CStakeNum::CStakeNum(int32_t n)  { bn_ = n; }
CStakeNum::CStakeNum(int64_t n)  { bn_ = n; }

CStakeNum::CStakeNum(uint8_t  n) { bn_ = n; }
CStakeNum::CStakeNum(uint16_t n) { bn_ = n; }
CStakeNum::CStakeNum(uint32_t n) { bn_ = n; }
CStakeNum::CStakeNum(uint64_t n) { bn_ = n; }

bool CStakeNum::isOne() const {
    return bn_ == 1;
}

bool CStakeNum::operator!() const {
    return bn_.isZero();
}

CStakeNum &CStakeNum::operator+=(const CStakeNum &b) {
    bn_ += bn_;
    return *this;
}

CStakeNum &CStakeNum::operator-=(const CStakeNum &b) {
    bn_ -= bn_;
    return *this;
}

CStakeNum &CStakeNum::operator*=(const CStakeNum &b) {
    bn_ *= bn_;
    return *this;
}

CStakeNum &CStakeNum::operator/=(const CStakeNum &b) {
    bn_ /= bn_;
    return *this;
}

CStakeNum &CStakeNum::operator%=(const CStakeNum &b) {
    bn_ %= bn_;
    return *this;
}

CStakeNum &CStakeNum::operator<<=(unsigned int shift) {
    //bn_ <<= bn_;
    return *this;
}

CStakeNum &CStakeNum::operator>>=(unsigned int shift) {
    //bn_ >>= bn_;
    return *this;
}

CStakeNum &CStakeNum::operator++() {
    bn_ += 1;
    return *this;
}

const CStakeNum CStakeNum::operator++(int) {
    const CStakeNum ret = *this;
    bn_ += 1;
    return ret;
}

CStakeNum &CStakeNum::operator--() {
    bn_ -= 1;
    return *this;
}

const CStakeNum CStakeNum::operator--(int) {
    const CStakeNum ret = *this;
    bn_ -= 1;
    return ret;
}

std::string CStakeNum::ToString(int nBase) const {
    return bn_.toString();
}

**/
