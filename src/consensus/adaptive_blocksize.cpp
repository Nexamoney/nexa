// Copyright (c) 2021-2026 The Bitcoin Unlimited developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "consensus/adaptive_blocksize.h"
#include "validation/forks.h"

CCriticalSection cs_median;
static CMedianWindow shortWindow GUARDED_BY(cs_median);
static CMedianWindow longWindow GUARDED_BY(cs_median);
static CBlockIndex *pindexTip_ShortWindow GUARDED_BY(cs_median) = nullptr;
static CBlockIndex *pindexTip_LongWindow GUARDED_BY(cs_median) = nullptr;

#ifdef DEBUG
static bool IsSorted(std::vector<uint64_t> &vData) { return std::is_sorted(vData.begin(), vData.end()); }
#endif

uint64_t CalculateMedian(std::vector<uint64_t> &vData)
{
    LOCK(cs_median);

    if (!(vData.size() % 2) || vData.empty())
        throw std::runtime_error("Data size does not contain an odd number of elements");

#ifdef DEBUG
    // Assert that data must already be sorted before we try to add another element. This takes
    // so only run this in debug mode.
    DbgAssert(IsSorted(vData), );
#endif
    std::vector<uint64_t>::iterator it = vData.begin();
    std::advance(it, (vData.size() - 1) / 2);
    return *it;
}

void InsertInSortedOrder(uint64_t nBlockSize, std::vector<uint64_t> &vData)
{
    // This feature is used to quickly add a new data element to an already sorted list
    // while preserving the sort order after the insert is complete.

    LOCK(cs_median);

#ifdef DEBUG
    // Assert that data must already be sorted before we try to add another element. This takes
    // time so only run this in debug mode.
    DbgAssert(IsSorted(vData), );
#endif

    auto it = std::lower_bound(vData.begin(), vData.end(), nBlockSize);
    vData.insert(it, nBlockSize);

#ifdef DEBUG
    // Make sure the data is still sorted (Only run in debug mode).
    DbgAssert(IsSorted(vData), );
#endif
}

void CMedianWindow::Assign(std::deque<uint64_t> &&vSizesOldestFirst)
{
    fifo = std::move(vSizesOldestFirst);
    std::vector<uint64_t> vSorted(fifo.begin(), fifo.end());
    std::sort(vSorted.begin(), vSorted.end());
    auto mid = vSorted.begin() + (vSorted.size() + 1) / 2;
    lower = std::multiset<uint64_t>(vSorted.begin(), mid);
    upper = std::multiset<uint64_t>(mid, vSorted.end());
}

void CMedianWindow::PushNewest(uint64_t nSize)
{
    fifo.push_back(nSize);
    if (lower.empty() || nSize <= *lower.rbegin())
        lower.insert(nSize);
    else
        upper.insert(nSize);
    Rebalance();
}

void CMedianWindow::PopOldest()
{
    assert(!fifo.empty());
    uint64_t nSize = fifo.front();
    fifo.pop_front();
    // Every element of upper is >= the largest of lower, so a size up to that largest one is in lower
    if (nSize <= *lower.rbegin())
        lower.erase(lower.find(nSize));
    else
        upper.erase(upper.find(nSize));
    Rebalance();
}

uint64_t CMedianWindow::Median() const
{
    assert(fifo.size() % 2 == 1);
    return *lower.rbegin();
}

void CMedianWindow::Rebalance()
{
    if (lower.size() > upper.size() + 1)
    {
        auto it = std::prev(lower.end());
        upper.insert(*it);
        lower.erase(it);
    }
    else if (upper.size() > lower.size())
    {
        auto it = upper.begin();
        lower.insert(*it);
        upper.erase(it);
    }
}

bool CalculateMedianSize(CBlockIndex *pindexNew,
    uint64_t nBlockSize,
    uint64_t nWindow,
    CMedianWindow &window,
    CBlockIndex **pindexTip,
    uint64_t &nMedianSize)
{
    LOCK(cs_median);

    // If we don't have the same previous blockindex then we must have switched
    // chains so we need to rebuild the data for the entire window if it exists.
    if (pindexNew && pindexNew->pprev != *pindexTip)
    {
        std::deque<uint64_t> vSizes;
        vSizes.push_front(nBlockSize);
        CBlockIndex *pindex = pindexNew->pprev;
        for (uint64_t i = 1; pindex && i <= nWindow; i++)
        {
            vSizes.push_front(pindex->GetBlockSize());
            pindex = pindex->pprev;
        }
        window.Assign(std::move(vSizes));
    }
    else
    {
        window.PushNewest(nBlockSize);
    }

    // update *pindexTip for the next call to CaculateMedianSize()
    *pindexTip = pindexNew;

    // Calculate the median value if we've met our window target
    assert(window.size() <= nWindow + 1);
    if (window.size() == nWindow + 1)
    {
        // An even count has no middle size: leave nMedianSize as it is, as before
        if (window.size() % 2)
            nMedianSize = window.Median();

        // remove the oldest value
        window.PopOldest();
        return true;
    }

    return false;
}

uint64_t CalculateNextMaxBlockSize(CBlockIndex *pindexPrev, uint64_t nBlockSize)
{
    uint64_t nBlockSizeMultiplier = Params().GetConsensus().nBlockSizeMultiplier;
    uint64_t nNextMaxBlockSize = Params().GetConsensus().nNextMaxBlockSize;

    if (!pindexPrev)
        return nNextMaxBlockSize;

    // Find the median blocksize values for both long and short windows. Whichever median is highest we will use to
    // determine the next max blocksize.
    uint64_t nMedianShortWindow = 0;
    bool fShortWindow = CalculateMedianSize(pindexPrev, nBlockSize, Params().GetConsensus().nShortBlockWindow,
        shortWindow, &pindexTip_ShortWindow, nMedianShortWindow);
    uint64_t nMedianLongWindow = 0;
    bool fLongWindow = CalculateMedianSize(pindexPrev, nBlockSize, Params().GetConsensus().nLongBlockWindow, longWindow,
        &pindexTip_LongWindow, nMedianLongWindow);

    // In general we will have both the long and short window median values, however during the initial mining
    // of the new chain we may not yet have either the short window or both short and long window median values.
    if (fLongWindow && fShortWindow)
    {
        LOG(VALIDATION, "Validation: 90/365 days median block size: %" PRIu64 "/%" PRIu64, nMedianShortWindow,
            nMedianLongWindow);
        nNextMaxBlockSize = std::max(nMedianShortWindow, nMedianLongWindow) * nBlockSizeMultiplier;
    }
    else if (fShortWindow)
    {
        LOG(VALIDATION, "Validation: 90 days median block size: %" PRIu64, nMedianShortWindow);
        nNextMaxBlockSize = nMedianShortWindow * nBlockSizeMultiplier;
    }
    LOG(VALIDATION, "Validation: Next maximum block size candidate (bytes): %" PRIu64, nNextMaxBlockSize);

    // If tailstorm is enabled (fork2) then the nextmaxblocksize must at least be tailstorm_k times the smallest
    // block possible (100Kb), because a subblock must be able to contain at least the largest transaction possible.
    // This means that if tailstorm_k is great than 4 then the nextmaxblocksize will be greater than the 2Mb size
    // currently configured. For example, if tailstorm_k is 120, then the nextmaxblocksize must be 12Mb (120 x 100Kb).
    if (IsUpgrade2Pending(pindexPrev) || IsUpgrade2Activated(pindexPrev))
    {
        nNextMaxBlockSize =
            std::max(nNextMaxBlockSize, Params().GetConsensus().tailstorm_k * DEFAULT_NEXT_MAX_BLOCK_SIZE);
    }
    else
    {
        nNextMaxBlockSize = std::max(nNextMaxBlockSize, Params().GetConsensus().nNextMaxBlockSize);
    }

    // make sure we are not over the maximum allowed
    nNextMaxBlockSize = std::min(nNextMaxBlockSize, DEFAULT_LARGEST_BLOCKSIZE_POSSIBLE);

    return nNextMaxBlockSize;
}
