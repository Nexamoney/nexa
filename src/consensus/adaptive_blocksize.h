// Copyright (c) 2021-2023 The Bitcoin Unlimited developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef ADAPTIVE_BLOCKSIZE_H
#define ADAPTIVE_BLOCKSIZE_H

#include "chain.h"
#include "chainparams.h"
#include "consensus/consensus.h"
#include "uint256.h"
#include <deque>
#include <set>

/** Add an element to an already sorted list such that the list remains sorted after the insert of new data.
 *  This sorting mechanism will not maintain the order of equivalents and so can not be used if a "stable sort"
 *  is needed.
 */
void InsertInSortedOrder(uint64_t nBlockSize, std::vector<uint64_t> &vData);

/** Return the next maximum block size allowed */
uint64_t CalculateNextMaxBlockSize(CBlockIndex *pindexPrev, uint64_t nBlockSize);

/** Return the max sigchecks allowed for a specified block size */
uint64_t GetMaxBlockSigChecks(uint64_t nBlockSize);

/** Caculated the median value from a vector of values */
uint64_t CalculateMedian(std::vector<uint64_t> &vData);

/** A sliding window of block sizes that gives its median without sorting or shifting the whole window:
 *  the sizes are kept in arrival order and as two sorted halves, so each update costs O(log n).
 */
class CMedianWindow
{
public:
    /** Replace the content with these sizes, given oldest first */
    void Assign(std::deque<uint64_t> &&vSizesOldestFirst);
    void PushNewest(uint64_t nSize);
    void PopOldest();
    /** The middle size; the number of sizes must be odd */
    uint64_t Median() const;
    size_t size() const { return fifo.size(); }

private:
    void Rebalance();

    std::deque<uint64_t> fifo; // arrival order, oldest first
    // lower holds the smaller half, and the middle size when the count is odd; upper holds the rest
    std::multiset<uint64_t> lower;
    std::multiset<uint64_t> upper;
};

/** Add the new block size to the window, rebuilding the window from the block index after a change of chain,
 *  and find the median once the window is full
 */
bool CalculateMedianSize(CBlockIndex *pindexNew,
    uint64_t nBlockSize,
    uint64_t nWindow,
    CMedianWindow &window,
    CBlockIndex **pindexTip,
    uint64_t &nMedianSize);

#endif
