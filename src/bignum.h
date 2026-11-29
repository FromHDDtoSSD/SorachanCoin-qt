// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2018-2021 The SorachanCoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_BIGNUM_H
#define BITCOIN_BIGNUM_H

#include <stdexcept>
#include <vector>
#include <prevector/prevector.h>
#include <openssl/bn.h>
#include <util.h>

class CBNUM {
public:
    typedef std::uint32_t limb_t;
    typedef std::uint64_t dlimb_t;
    static const limb_t BASE = 1000000000U;
    static const int BASE_DIGITS = 9;

    CBNUM() : neg_(false) {}

    template <typename T,
              typename = typename std::enable_if<std::is_integral<T>::value>::type>
    CBNUM(T v) : neg_(false) {
        unsigned long long m;
        if (std::is_signed<T>::value && v < 0) {
            neg_ = true;
            m = 0ULL - static_cast<unsigned long long>(v);
        } else {
            m = static_cast<unsigned long long>(v);
        }
        while (m) {
            d_.push_back(static_cast<limb_t>(m % BASE));
            m /= BASE;
        }
        trim();
    }

    CBNUM(const std::string& s) : neg_(false) { parse(s); }
    CBNUM(const char* s) : neg_(false) { parse(std::string(s)); }

    std::string toString() const {
        if (d_.empty()) return "0";
        std::string s;
        if (neg_) s += '-';
        s += std::to_string(d_.back());
        for (std::size_t i = d_.size() - 1; i-- > 0;) {
            std::string part = std::to_string(d_[i]);
            s.append(BASE_DIGITS - part.size(), '0');
            s += part;
        }
        return s;
    }

    bool isZero() const { return d_.empty(); }
    bool isNegative() const { return neg_; }
    CBNUM abs() const { CBNUM r(*this); r.neg_ = false; return r; }

    CBNUM operator+() const { return *this; }
    CBNUM operator-() const {
        CBNUM r(*this);
        if (!r.d_.empty()) r.neg_ = !r.neg_;
        return r;
    }

    CBNUM& operator+=(const CBNUM& o) { return *this = add(*this, o); }
    CBNUM& operator-=(const CBNUM& o) { return *this = add(*this, -o); }
    CBNUM& operator*=(const CBNUM& o) { return *this = mul(*this, o); }
    CBNUM& operator/=(const CBNUM& o) { CBNUM q, r; divmod(*this, o, q, r); return *this = q; }
    CBNUM& operator%=(const CBNUM& o) { CBNUM q, r; divmod(*this, o, q, r); return *this = r; }

    friend CBNUM operator+(const CBNUM& a, const CBNUM& b) { return add(a, b); }
    friend CBNUM operator-(const CBNUM& a, const CBNUM& b) { return add(a, -b); }
    friend CBNUM operator*(const CBNUM& a, const CBNUM& b) { return mul(a, b); }

    friend CBNUM operator/(const CBNUM& a, const CBNUM& b) {
        CBNUM q, r; divmod(a, b, q, r); return q;
    }

    friend CBNUM operator%(const CBNUM& a, const CBNUM& b) {
        CBNUM q, r; divmod(a, b, q, r); return r;
    }

    static void divmod(const CBNUM& a, const CBNUM& b, CBNUM& q, CBNUM& r) {
        if (b.d_.empty()) throw std::domain_error("CBNUM: division by zero");
        CBNUM qq, rr;
        divmodMag(a.d_, b.d_, qq.d_, rr.d_);
        qq.neg_ = (a.neg_ != b.neg_);
        rr.neg_ = a.neg_;
        qq.trim();
        rr.trim();
        q = qq;
        r = rr;
    }

    friend bool operator==(const CBNUM& a, const CBNUM& b) { return cmp(a, b) == 0; }
    friend bool operator!=(const CBNUM& a, const CBNUM& b) { return cmp(a, b) != 0; }
    friend bool operator<(const CBNUM& a, const CBNUM& b) { return cmp(a, b) < 0; }
    friend bool operator>(const CBNUM& a, const CBNUM& b) { return cmp(a, b) > 0; }
    friend bool operator<=(const CBNUM& a, const CBNUM& b) { return cmp(a, b) <= 0; }
    friend bool operator>=(const CBNUM& a, const CBNUM& b) { return cmp(a, b) >= 0; }

    friend std::ostream& operator<<(std::ostream& os, const CBNUM& n) {
        return os << n.toString();
    }

    friend std::istream& operator>>(std::istream& is, CBNUM& n) {
        std::string s;
        if (is >> s) {
            try { n.parse(s); }
            catch (const std::invalid_argument&) { is.setstate(std::ios::failbit); }
        }
        return is;
    }

private:
    typedef std::vector<limb_t> mag_t;
    mag_t d_;
    bool neg_;

    void trim() {
        while (!d_.empty() && d_.back() == 0) d_.pop_back();
        if (d_.empty()) neg_ = false;
    }

    static void trimMag(mag_t& m) {
        while (!m.empty() && m.back() == 0) m.pop_back();
    }

    void parse(const std::string& str) {
        d_.clear();
        neg_ = false;
        std::size_t i = 0, n = str.size();
        while (i < n && (str[i] == ' ' || str[i] == '\t')) ++i;
        bool neg = false;
        if (i < n && (str[i] == '+' || str[i] == '-')) { neg = (str[i] == '-'); ++i; }
        std::size_t start = i;
        while (i < n && str[i] >= '0' && str[i] <= '9') ++i;
        std::size_t end = i;
        while (i < n && (str[i] == ' ' || str[i] == '\t' || str[i] == '\n' || str[i] == '\r')) ++i;
        if (start == end || i != n)
            throw std::invalid_argument("CBNUM: invalid number string");
        for (std::size_t pos = end; pos > start;) {
            std::size_t len = std::min<std::size_t>(BASE_DIGITS, pos - start);
            pos -= len;
            limb_t v = 0;
            for (std::size_t k = 0; k < len; ++k) v = v * 10 + (str[pos + k] - '0');
            d_.push_back(v);
        }
        neg_ = neg;
        trim();
    }

    static int cmpMag(const mag_t& a, const mag_t& b) {
        if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
        for (std::size_t i = a.size(); i-- > 0;)
            if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
        return 0;
    }

    static int cmp(const CBNUM& a, const CBNUM& b) {
        if (a.neg_ != b.neg_) return a.neg_ ? -1 : 1;
        int c = cmpMag(a.d_, b.d_);
        return a.neg_ ? -c : c;
    }

    static mag_t addMag(const mag_t& a, const mag_t& b) {
        const mag_t& x = a.size() >= b.size() ? a : b;
        const mag_t& y = a.size() >= b.size() ? b : a;
        mag_t r;
        r.reserve(x.size() + 1);
        limb_t carry = 0;
        for (std::size_t i = 0; i < x.size(); ++i) {
            limb_t s = x[i] + (i < y.size() ? y[i] : 0) + carry;
            if (s >= BASE) { s -= BASE; carry = 1; } else carry = 0;
            r.push_back(s);
        }
        if (carry) r.push_back(carry);
        return r;
    }

    static mag_t subMag(const mag_t& a, const mag_t& b) {
        mag_t r;
        r.reserve(a.size());
        int borrow = 0;
        for (std::size_t i = 0; i < a.size(); ++i) {
            long long s = static_cast<long long>(a[i]) - borrow - (i < b.size() ? b[i] : 0);
            if (s < 0) { s += BASE; borrow = 1; } else borrow = 0;
            r.push_back(static_cast<limb_t>(s));
        }
        trimMag(r);
        return r;
    }

    static mag_t mulMag(const mag_t& a, const mag_t& b) {
        if (a.empty() || b.empty()) return mag_t();
        std::vector<dlimb_t> t(a.size() + b.size(), 0);
        for (std::size_t i = 0; i < a.size(); ++i) {
            dlimb_t carry = 0;
            for (std::size_t j = 0; j < b.size(); ++j) {
                dlimb_t cur = t[i + j] + static_cast<dlimb_t>(a[i]) * b[j] + carry;
                t[i + j] = cur % BASE;
                carry = cur / BASE;
            }
            std::size_t k = i + b.size();
            while (carry) {
                dlimb_t cur = t[k] + carry;
                t[k] = cur % BASE;
                carry = cur / BASE;
                ++k;
            }
        }
        mag_t r(t.size());
        for (std::size_t i = 0; i < t.size(); ++i) r[i] = static_cast<limb_t>(t[i]);
        trimMag(r);
        return r;
    }

    static mag_t mulSmall(const mag_t& a, limb_t m) {
        mag_t r;
        r.reserve(a.size() + 1);
        dlimb_t carry = 0;
        for (std::size_t i = 0; i < a.size(); ++i) {
            dlimb_t cur = static_cast<dlimb_t>(a[i]) * m + carry;
            r.push_back(static_cast<limb_t>(cur % BASE));
            carry = cur / BASE;
        }
        if (carry) r.push_back(static_cast<limb_t>(carry));
        trimMag(r);
        return r;
    }

    static mag_t divSmall(const mag_t& a, limb_t m, limb_t& rem) {
        mag_t q(a.size());
        dlimb_t r = 0;
        for (std::size_t i = a.size(); i-- > 0;) {
            dlimb_t cur = r * BASE + a[i];
            q[i] = static_cast<limb_t>(cur / m);
            r = cur % m;
        }
        rem = static_cast<limb_t>(r);
        trimMag(q);
        return q;
    }

    static void divmodMag(const mag_t& a, const mag_t& b, mag_t& q, mag_t& r) {
        if (cmpMag(a, b) < 0) { q.clear(); r = a; return; }
        if (b.size() == 1) {
            limb_t rem;
            q = divSmall(a, b[0], rem);
            r.clear();
            if (rem) r.push_back(rem);
            return;
        }
        const std::size_t n = b.size();
        const std::size_t m = a.size() - n;
        const limb_t f = static_cast<limb_t>(BASE / (static_cast<dlimb_t>(b.back()) + 1));
        mag_t u = mulSmall(a, f);
        mag_t v = mulSmall(b, f);
        u.resize(a.size() + 1, 0);
        q.assign(m + 1, 0);

        for (std::size_t j = m + 1; j-- > 0;) {
            dlimb_t num = static_cast<dlimb_t>(u[j + n]) * BASE + u[j + n - 1];
            dlimb_t qhat = num / v[n - 1];
            dlimb_t rhat = num % v[n - 1];
            while (qhat >= BASE ||
                   qhat * v[n - 2] > rhat * BASE + u[j + n - 2]) {
                --qhat;
                rhat += v[n - 1];
                if (rhat >= BASE) break;
            }

            long long borrow = 0;
            dlimb_t carry = 0;
            for (std::size_t i = 0; i < n; ++i) {
                dlimb_t p = qhat * v[i] + carry;
                carry = p / BASE;
                long long s = static_cast<long long>(u[i + j]) - borrow
                              - static_cast<long long>(p % BASE);
                if (s < 0) { s += BASE; borrow = 1; } else borrow = 0;
                u[i + j] = static_cast<limb_t>(s);
            }
            long long s = static_cast<long long>(u[j + n]) - borrow
                          - static_cast<long long>(carry);
            if (s < 0) { s += BASE; borrow = 1; } else borrow = 0;
            u[j + n] = static_cast<limb_t>(s);

            if (borrow) {
                --qhat;
                limb_t c = 0;
                for (std::size_t i = 0; i < n; ++i) {
                    limb_t t = u[i + j] + v[i] + c;
                    if (t >= BASE) { t -= BASE; c = 1; } else c = 0;
                    u[i + j] = t;
                }
                u[j + n] = static_cast<limb_t>((u[j + n] + c) % BASE);
            }
            q[j] = static_cast<limb_t>(qhat);
        }
        trimMag(q);
        u.resize(n);
        trimMag(u);
        limb_t dummy;
        r = divSmall(u, f, dummy);
    }

    static CBNUM add(const CBNUM& a, const CBNUM& b) {
        CBNUM r;
        if (a.neg_ == b.neg_) {
            r.d_ = addMag(a.d_, b.d_);
            r.neg_ = a.neg_;
        } else {
            int c = cmpMag(a.d_, b.d_);
            if (c == 0) return CBNUM();
            if (c > 0) { r.d_ = subMag(a.d_, b.d_); r.neg_ = a.neg_; }
            else       { r.d_ = subMag(b.d_, a.d_); r.neg_ = b.neg_; }
        }
        r.trim();
        return r;
    }

    static CBNUM mul(const CBNUM& a, const CBNUM& b) {
        CBNUM r;
        r.d_ = mulMag(a.d_, b.d_);
        r.neg_ = (a.neg_ != b.neg_);
        r.trim();
        return r;
    }
};

#ifdef CSCRIPT_PREVECTOR_ENABLE
using bignum_vector = prevector<PREVECTOR_N, uint8_t>;
#else
using bignum_vector = std::vector<uint8_t>;
#endif

/** RAII encapsulated BN_CTX (OpenSSL bignum context) */
class CAutoBN_CTX
{
private:
    CAutoBN_CTX(const CAutoBN_CTX &)=delete;
    CAutoBN_CTX &operator=(const CAutoBN_CTX &)=delete;
    CAutoBN_CTX(CAutoBN_CTX &&)=delete;
    CAutoBN_CTX &operator=(CAutoBN_CTX &&)=delete;

    BN_CTX *pctx;
    BN_CTX *operator=(BN_CTX *pnew) { return pctx = pnew; }

public:
    CAutoBN_CTX() {
        pctx = ::BN_CTX_new();
    }

    virtual ~CAutoBN_CTX() {
        if (pctx != nullptr) {
            ::BN_CTX_free(pctx);
        }
    }

    operator BN_CTX *() { return pctx; }
    BN_CTX &operator*() { return *pctx; }
    BN_CTX **operator&() { return &pctx; }
    bool operator!() { return (pctx == nullptr); }
};

/*
 * C++ wrapper for BIGNUM (OpenSSL bignum)
 */
class CBigNum : public BIGNUM
{
public:
    CBigNum() {
        ::BN_init(this);
    }

    CBigNum(const CBigNum& b) {
        ::BN_init(this);
        ::BN_copy(this, &b);
    }

    CBigNum &operator=(const CBigNum &b) {
        ::BN_copy(this, &b);
        return *this;
    }

    ~CBigNum() {
        ::BN_clear_free(this);
    }

    CBigNum(int8_t  n)  { ::BN_init(this); if (n >= 0) {setuint32(n);} else {setint64(n);} }
    CBigNum(int16_t n)  { ::BN_init(this); if (n >= 0) {setuint32(n);} else {setint64(n);} }
    CBigNum(int32_t n)  { ::BN_init(this); if (n >= 0) {setuint32(n);} else {setint64(n);} }
    CBigNum(int64_t n)  { ::BN_init(this); if (n >= 0) {setuint64(n);} else {setint64(n);} }

    CBigNum(uint8_t  n) { ::BN_init(this); setuint32(n); }
    CBigNum(uint16_t n) { ::BN_init(this); setuint32(n); }
    CBigNum(uint32_t n) { ::BN_init(this); setuint32(n); }
    CBigNum(uint64_t n) { ::BN_init(this); setuint64(n); }

    explicit CBigNum(uint256 n) { BN_init(this); setuint256(n); }

    explicit CBigNum(const bignum_vector &vch) {
        ::BN_init(this);
        setvch(vch);
    }

    void setuint32(uint32_t n) {
        ::BN_set_word(this, n);
    }

    void setint64(int64_t sn) {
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

    void setuint64(uint64_t n) { // Use BN_set_word if word size is sufficient for uint64_t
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
    void setuint(HASH n) {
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

    void setuint160(uint160 n) {
        setuint<uint160>(n);
    }

    void setuint256(uint256 n) {
        setuint<uint256>(n);
    }

    template <typename HASH>
    HASH getuint() const {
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

    uint64_t getuint64() const {
        return getuint<uint64_t>();
    }

    uint160 getuint160() const {
        return getuint<uint160>();
    }

    uint256 getuint256() const {
        return getuint<uint256>();
    }

    uint32_t getuint32() const {
        return ::BN_get_word(this);
    }

    int32_t getint32() const {
        uint64_t n = ::BN_get_word(this);
        if (! BN_is_negative(this)) {
            return (n > (uint64_t)std::numeric_limits<int32_t>::max() ? std::numeric_limits<int32_t>::max() : (int32_t)n);
        } else {
            return (n > (uint64_t)std::numeric_limits<int32_t>::max() ? std::numeric_limits<int32_t>::min() : -(int32_t)n);
        }
    }

    void setBytes(const std::vector<uint8_t>& vchBytes) {
        ::BN_bin2bn(&vchBytes[0], (int)vchBytes.size(), this);
    }

    std::vector<uint8_t> getBytes() const {
        int nBytes = BN_num_bytes(this);
        std::vector<uint8_t> vchBytes(nBytes);
        ::BN_bn2bin(this, &vchBytes[0]);
        return vchBytes;
    }

    void setvch(const bignum_vector &vch) {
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

    bignum_vector getvch() const {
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

    CBigNum &SetCompact(uint32_t nCompact) {
        uint32_t nSize = nCompact >> 24;
        std::vector<uint8_t> vch(4 + nSize);
        vch[3] = nSize;

        if (nSize >= 1) { vch[4] = (nCompact >> 16) & 0xff; }
        if (nSize >= 2) { vch[5] = (nCompact >> 8) & 0xff; }
        if (nSize >= 3) { vch[6] = (nCompact >> 0) & 0xff; }
        ::BN_mpi2bn(&vch[0], (int) vch.size(), this);
        return *this;
    }

    uint32_t GetCompact() const {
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

    void SetHex(const std::string &str) {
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

    std::string ToString(int nBase=10) const { // nBase F10 is Decimal. 16 is Hex.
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

    std::string GetHex() const {
        return ToString(16);
    }

    unsigned int GetSerializeSize() const {
        return ::GetSerializeSize(getvch());
    }

    template<typename Stream>
    void Serialize(Stream &s) const {
        ::Serialize(s, getvch());
    }

    template<typename Stream>
    void Unserialize(Stream &s) {
        bignum_vector vch;
        ::Unserialize(s, vch);
        setvch(vch);
    }

    bool isOne() const {
        return BN_is_one(this);
    }

    bool operator!() const {
        return BN_is_zero(this);
    }

    CBigNum& operator+=(const CBigNum &b) {
        ::BN_add(this, this, &b);
        return *this;
    }

    CBigNum &operator-=(const CBigNum &b) {
        *this = *this - b;
        return *this;
    }

    CBigNum &operator*=(const CBigNum &b) {
        CAutoBN_CTX pctx;
        ::BN_mul(this, this, &b, pctx);
        return *this;
    }

    CBigNum &operator/=(const CBigNum &b) {
        *this = *this / b;
        return *this;
    }

    CBigNum &operator%=(const CBigNum &b) {
        *this = *this % b;
        return *this;
    }

    CBigNum &operator<<=(unsigned int shift) {
        ::BN_lshift(this, this, shift);
        return *this;
    }

    CBigNum &operator>>=(unsigned int shift) {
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

    CBigNum &operator++() {
        ::BN_add(this, this, BN_value_one());
        return *this;
    }

    const CBigNum operator++(int) {
        const CBigNum ret = *this;
        ++(*this);
        return ret;
    }

    CBigNum& operator--() {
        CBigNum r;
        ::BN_sub(&r, this, BN_value_one());
        *this = r;
        return *this;
    }

    const CBigNum operator--(int) {
        const CBigNum ret = *this;
        --(*this);
        return ret;
    }

    friend const CBigNum operator-(const CBigNum &a, const CBigNum &b) { // c = a - b
        CBigNum r;
        ::BN_sub(&r, &a, &b);
        return r;
    }

    friend const CBigNum operator+(const CBigNum &a, const CBigNum &b) { // c = a + b
        CBigNum r;
        ::BN_add(&r, &a, &b);
        return r;
    }

    friend const CBigNum operator-(const CBigNum &a) { // c = -a
        CBigNum r(a);
        ::BN_set_negative(&r, !BN_is_negative(&r));
        return r;
    }

    friend const CBigNum operator*(const CBigNum &a, const CBigNum &b) { // c = a * b
        CAutoBN_CTX pctx;
        CBigNum r;
        ::BN_mul(&r, &a, &b, pctx);
        return r;
    }

    friend const CBigNum operator/(const CBigNum &a, const CBigNum &b) { // c = a / b
        CAutoBN_CTX pctx;
        CBigNum r;
        ::BN_div(&r, nullptr, &a, &b, pctx);
        return r;
    }

    static bool IsNegative(const CBigNum &a) {
        return BN_is_negative(&a);
    }

    static void GetDivMod(const CBigNum &a, const CBigNum &b, CBigNum &div, CBigNum &mod) { // div and mod
        CAutoBN_CTX pctx;
        ::BN_div(&div, &mod, &a, &b, pctx);
    }

    friend const CBigNum operator%(const CBigNum &a, const CBigNum &b) { // c = a % b
        CAutoBN_CTX pctx;
        CBigNum r;
        ::BN_nnmod(&r, &a, &b, pctx);
        return r;
    }

    friend const CBigNum operator<<(const CBigNum &a, unsigned int shift) { // c = a << shift
        CBigNum r;
        ::BN_lshift(&r, &a, shift);
        return r;
    }

    friend const CBigNum operator>>(const CBigNum &a, unsigned int shift) { // c = a >> shift
        CBigNum r = a;
        r >>= shift;
        return r;
    }

    friend bool operator==(const CBigNum &a, const CBigNum &b) { return (::BN_cmp(&a, &b) == 0); }
    friend bool operator!=(const CBigNum &a, const CBigNum &b) { return (::BN_cmp(&a, &b) != 0); }
    friend bool operator<=(const CBigNum &a, const CBigNum &b) { return (::BN_cmp(&a, &b) <= 0); }
    friend bool operator>=(const CBigNum &a, const CBigNum &b) { return (::BN_cmp(&a, &b) >= 0); }
    friend bool operator<(const CBigNum &a, const CBigNum &b)  { return (::BN_cmp(&a, &b) < 0); }
    friend bool operator>(const CBigNum &a, const CBigNum &b)  { return (::BN_cmp(&a, &b) > 0); }
};

#endif
