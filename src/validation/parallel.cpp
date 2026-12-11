// Copyright (c) 2016-2026 The Bitcoin Unlimited developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "parallel.h"

#include "blockrelay/blockrelay_common.h"
#include "blockrelay/compactblock.h"
#include "blockrelay/graphene.h"
#include "blockstorage/blockstorage.h"
#include "chainparams.h"
#include "core_io.h"
#include "dosman.h"
#include "net.h"
#include "pow.h"
#include "requestManager.h"
#include "script/sigcache.h"
#include "timedata.h"
#include "txorphanpool.h"
#include "unlimited.h"
#include "util.h"
#include "utiltime.h"
#include "validation/tailstorm.h"
#include "validation/validation.h"
#include <map>
#include <string>
#include <vector>

#include <boost/thread/thread.hpp>

extern CTweak<bool> parallelTweak;

using namespace std;

static const unsigned int nDagScriptCheckQueues = 1;

std::unique_ptr<CParallelValidation> PV;

bool ShutdownRequested();
static void HandleBlockMessageThread(CNodeRef noderef, const string strCommand, ConstCBlockRef pblock);

static void AddScriptCheckThreads(int i, CCheckQueue<CScriptCheck> *pqueue)
{
    ostringstream tName;
    tName << "scriptchk" << i;
    RenameThread(tName.str().c_str());
    pqueue->Thread();
}

bool CScriptCheck::operator()()
{
    const CScript &scriptSig = sis.tx->vin[sis.nIn].scriptSig;
    ScriptMachineResourceTracker smRes;
    unsigned int nFlags = checker.flags();
    if (!VerifyScript(scriptSig, scriptPubKey, nFlags, sis, &error, &smRes))
    {
        LOG(SCRIPT, "Script Error: %s\n", ScriptErrorString(error));
        LOG(SCRIPT, " Hex:\n  Satisfier Args: %s\n  Template Script: %s\n  Flags: %lx", scriptSig.GetHex(),
            scriptPubKey.GetHex(), nFlags);
        LOG(SCRIPT, " Asm:\n  Satisfier Args: %s\n  Template Script: %s\n", ScriptToAsmStr(scriptSig, true),
            ScriptToAsmStr(scriptPubKey, false));
        return false;
    }
    if (resourceTracker)
    {
        resourceTracker->UpdateConsensusSigChecks(smRes.consensusSigCheckCount);
    }
    // Per-input sigcheck density rule. Consensus, not just standardness: blocks run this check too, whatever the
    // flags. VerifyScript already stops at the same limit for template scripts.
    {
        const uint64_t maxChecks = MaxSigChecksForScriptSig(scriptSig.size());
        if (smRes.consensusSigCheckCount > maxChecks)
        {
            error = SCRIPT_ERR_SIGCHECKS_LIMIT_EXCEEDED;
            LOG(SCRIPT, "Sigchecks limit exceeded, with %d sigchecks: satisfier script len (%d) allows %d",
                smRes.consensusSigCheckCount, scriptSig.size(), maxChecks);
            return false;
        }
    }
    return true;
}

CParallelValidation::CParallelValidation() : nThreads(0), semThreadCount(numScriptCheckQueues.Value())
{
    auto nScriptCheckQueues = numScriptCheckQueues.Value();
    // There are nScriptCheckQueues which are used to validate blocks in parallel. Each block
    // that validates will use one script check queue which must *not* be shared with any other
    // validating block. Furthermore, each script check queue has a number of threads which it
    // controls and which do the actual validating of scripts.

    // Determine the number of threads to use for each check queue.
    //
    //-par=0 means autodetect number of cores.
    nThreads = GetArg("-par", DEFAULT_SCRIPTCHECK_THREADS);
    if (nThreads <= 0)
    {
        nThreads += GetNumCores();
    }

    // Must always assign at least one thread in case GetNumCores() fails.
    if (nThreads <= 0)
    {
        nThreads = 1;
    }
    else if (nThreads > MAX_SCRIPTCHECK_THREADS)
    {
        nThreads = MAX_SCRIPTCHECK_THREADS;
    }

    // Create each script check queue with all associated threads.
    LOGA("Launching %d ScriptQueues each using %d threads for script verification\n", nScriptCheckQueues, nThreads);
    while (QueueCount() < (nScriptCheckQueues + nDagScriptCheckQueues))
    {
        auto queue = new CCheckQueue<CScriptCheck>(128);
        for (unsigned int i = 1; i <= nThreads; i++)
        {
            threadGroup.create_thread(boost::bind(&AddScriptCheckThreads, i + 1, queue));
        }
        vQueues.push_back(queue);
    }

    // Must always have at least one scriptcheck thread running or we'll
    // end up not validating signatures when new blocks are mined.
    DbgAssert(nThreads >= 1, nThreads = 1);
}

CParallelValidation::~CParallelValidation()
{
    for (auto queue : vQueues)
        queue->Shutdown();
    threadGroup.join_all();
    for (auto queue : vQueues)
        delete queue;
}

unsigned int CParallelValidation::QueueCount()
{
    // Only modified in constructor so no lock currently needed
    return vQueues.size();
}

bool CParallelValidation::BeginValidation(const boost::thread::id this_id,
    const CBlockIndex *pindex,
    const bool fParallel)
{
    if (fParallel)
    {
        AssertLockHeld(cs_main);

        // If the chain tip has passed this block by, its an orphan.  It cannot be connected to the active chain, so
        // return.
        if (chainActive.Tip()->chainWork() > pindex->chainWork())
        {
            LOGA("returning because chainactive tip is now ahead of chainwork for this block\n");
            return false;
        }

        LOCK(cs_blockvalidationthread);
        assert(mapBlockValidationThreads.count(this_id) > 0);
        CHandleBlockMsgThreads *pValidationThread = &mapBlockValidationThreads[this_id];
        pValidationThread->hash = pindex->GetBlockHash();

        // We need to place a Quit here because we do not want to assign a script queue to a thread of activity
        // if another thread has just won the race and has sent an fQuit.
        if (pValidationThread->fQuit)
        {
            LOG(PARALLEL, "fQuit 0 called - Stopping validation of %s and returning\n",
                pValidationThread->hash.ToString());
            return false;
        }

        // Check whether a thread is aleady validating this very same block.  It can happen at times when a block
        // arrives while a previous blocks is still validating or just finishing it's validation and grabs the next
        // block to validate.
        map<boost::thread::id, CParallelValidation::CHandleBlockMsgThreads>::iterator iter =
            mapBlockValidationThreads.begin();
        while (iter != mapBlockValidationThreads.end())
        {
            if ((*iter).second.hash == pindex->GetBlockHash() && (*iter).second.fIsValidating &&
                !(*iter).second.fQuit && (*iter).first != this_id)
            {
                LOG(PARALLEL, "Returning because another thread is already validating this block\n");
                return false;
            }
            iter++;
        }

        // Assign the nSequenceId for the block being validated in this thread.
        {
            READLOCK(cs_mapBlockIndex);
            if (pindex->nSequenceId > 0)
                pValidationThread->nSequenceId = pindex->nSequenceId;
        }
        pValidationThread->fIsValidating = true;
    }

    return true;
}

void CParallelValidation::Cleanup(const ConstCBlockRef pblock, CBlockIndex *pindex)
{
    if (!IsSummaryBlock(pblock))
        return;

    // Swap the block index sequence id's such that the winning block has the lowest id and all other id's
    // are still in their same order relative to each other.
    LOCK(cs_blockvalidationthread);
    {
        boost::thread::id this_id(boost::this_thread::get_id()); // get this thread's id

        // Create a vector sorted by nSequenceId so that we can iterate through in desc order and adjust the
        // nSequenceId values according to which block won the validation race.
        std::vector<std::pair<uint32_t, uint256> > vSequenceId;
        map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi = mapBlockValidationThreads.begin();
        while (mi != mapBlockValidationThreads.end())
        {
            if ((*mi).first != this_id && (*mi).second.hashPrevBlock == pblock->GetBlockHeader().hashPrevBlock)
                vSequenceId.push_back(make_pair((*mi).second.nSequenceId, (*mi).second.hash));
            mi++;
        }
        std::sort(vSequenceId.begin(), vSequenceId.end());

        WRITELOCK(cs_mapBlockIndex);
        // nSequenceId is part of the setBlockIndexCandidates sort key, so take a block out of the set while
        // its nSequenceId changes and put it back afterwards
        const bool fWinnerCandidate = setBlockIndexCandidates.erase(pindex) > 0;
        std::vector<std::pair<uint32_t, uint256> >::reverse_iterator riter = vSequenceId.rbegin();
        while (riter != vSequenceId.rend())
        {
            // Swap the nSequenceId so that we end up with the lowest index for the winning block.  This is so
            // later if we need to look up pindexMostWork it will be pointing to this winning block.
            if (pindex->nSequenceId > (*riter).first)
            {
                uint32_t nId = pindex->nSequenceId;
                DbgAssert(nId > 0, nId = 1);
                DbgAssert((*riter).first > 0, (*riter).first = 1);

                LOG(PARALLEL, "swapping sequence id for block %s before %d after %d\n", pblock->GetHash().ToString(),
                    pindex->nSequenceId, (*riter).first);
                pindex->nSequenceId = (*riter).first;
                (*riter).first = nId;

                BlockMap::iterator it = mapBlockIndex.find((*riter).second);
                if (it != mapBlockIndex.end())
                {
                    const bool fCandidate = setBlockIndexCandidates.erase(it->second) > 0;
                    it->second->nSequenceId = nId;
                    if (fCandidate)
                        setBlockIndexCandidates.insert(it->second);
                }
            }
            riter++;
        }
        if (fWinnerCandidate)
            setBlockIndexCandidates.insert(pindex);
    }
}

void CParallelValidation::QuitCompetingThreads(const uint256 &prevBlockHash, bool fSummaryBlock)
{
    if (!fSummaryBlock)
        return;

    // Kill other competing summary block threads but not this one.
    LOCK(cs_blockvalidationthread);
    {
        boost::thread::id this_id(boost::this_thread::get_id()); // get this thread's id

        map<boost::thread::id, CHandleBlockMsgThreads>::iterator iter = mapBlockValidationThreads.begin();
        while (iter != mapBlockValidationThreads.end())
        {
            map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi =
                iter++; // increment to avoid iterator becoming
            // Interrupt threads:  We want to stop any threads that have lost the validation race. We have to compare
            //                     at the previous block hashes to make the determination.  If they match then it must
            //                     be a parallel block validation that was happening.
            if ((*mi).first != this_id && (*mi).second.hashPrevBlock == prevBlockHash && (*mi).second.fSummaryBlock)
            {
                Quit(mi);
                LOG(PARALLEL, "Interrupting a PV thread with blockhash %s and previous blockhash %s\n",
                    (*mi).second.hash.ToString(), prevBlockHash.ToString());
            }
        }
    }
}

bool CParallelValidation::IsAlreadyValidating(const NodeId nodeid, const uint256 blockhash)
{
    // Don't allow a second thinblock to validate if this node is already in the process of validating a block.
    LOCK(cs_blockvalidationthread);
    map<boost::thread::id, CParallelValidation::CHandleBlockMsgThreads>::iterator iter =
        mapBlockValidationThreads.begin();
    while (iter != mapBlockValidationThreads.end())
    {
        if ((*iter).second.nodeid == nodeid && (*iter).second.hash == blockhash)
        {
            return true;
        }
        iter++;
    }
    return false;
}

void CParallelValidation::StopAllValidationThreads()
{
    const boost::thread::id this_id = boost::thread::id();

    LOCK(cs_blockvalidationthread);
    map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi = mapBlockValidationThreads.begin();
    while (mi != mapBlockValidationThreads.end())
    {
        if ((*mi).first != this_id) // we don't want to kill our own thread
        {
            Quit(mi);
        }
        mi++;
    }
}

void CParallelValidation::StopAllSummaryBlockValidationThreads(const boost::thread::id this_id)
{
    LOCK(cs_blockvalidationthread);
    map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi = mapBlockValidationThreads.begin();
    while (mi != mapBlockValidationThreads.end())
    {
        if ((*mi).first != this_id && (*mi).second.fSummaryBlock) // we don't want to kill our own thread
        {
            Quit(mi);
        }
        mi++;
    }
}

void CParallelValidation::StopAllSummaryBlockValidationThreads(const uint32_t nChainWork)
{
    boost::thread::id this_id(boost::this_thread::get_id());

    LOCK(cs_blockvalidationthread);
    map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi = mapBlockValidationThreads.begin();
    while (mi != mapBlockValidationThreads.end())
    {
        // Kill any threads that have less than or equal to our own chain work we are working on.  We use
        // this method when we're mining our own block.  In that event we want to give priority to our own
        // block rather than any competing block or chain.
        if (((*mi).first != this_id) && (*mi).second.nChainWork <= nChainWork &&
            (*mi).second.nMostWorkOurFork <= nChainWork && (*mi).second.fSummaryBlock)
        {
            Quit(mi);
        }
        mi++;
    }
}

void CParallelValidation::WaitForAllValidationThreadsToStop()
{
    // Wait for threads to finish and cleanup
    while (true)
    {
        // We must unlock before sleeping so that any blockvalidation threads
        // that are quitting can grab the lock and cleanup
        {
            LOCK(cs_blockvalidationthread);
            if (mapBlockValidationThreads.size() == 0 && numLaunchedThreads == 0)
                break;
        }
        MilliSleep(100);
    }
}

bool CParallelValidation::Enabled() { return parallelTweak.Value(); }
void CParallelValidation::InitThread(const boost::thread::id this_id, const CNode *pfrom, ConstCBlockRef pblock)
{
    LOCK(cs_blockvalidationthread);
    assert(mapBlockValidationThreads.count(this_id) == 0); // this id should not already be in use
    mapBlockValidationThreads.emplace(this_id,
        CHandleBlockMsgThreads{nullptr, pblock->GetHash(), pblock->hashPrevBlock, pblock->nBits, pblock->nBits, INT_MAX,
            GetTimeMillis(), pblock->GetBlockSize(), false, pfrom->id, false, false, IsSummaryBlock(pblock)});

    numBlocksValidating.store(mapBlockValidationThreads.size());

    LOG(PARALLEL, "Launching validation for %s with number of block validation threads running: %d\n",
        pblock->GetHash().ToString(), mapBlockValidationThreads.size());
}

void CParallelValidation::Erase(const boost::thread::id this_id)
{
    LOCK(cs_blockvalidationthread);
    if (mapBlockValidationThreads.count(this_id))
        mapBlockValidationThreads.erase(this_id);

    numBlocksValidating.store(mapBlockValidationThreads.size());
}

void CParallelValidation::Quit(std::map<boost::thread::id, CHandleBlockMsgThreads>::iterator iter)
{
    AssertLockHeld(cs_blockvalidationthread);
    LOG(PARALLEL, "Sending Quit() to PV thread and associated script validation threads\n");

    // Quit script validation threads
    if (iter->second.pScriptQueue != nullptr)
        iter->second.pScriptQueue->Quit();

    // Send signal for PV thread to exit
    iter->second.fQuit = true;

    // We are finished with this thread so reset the reorg flag.
    iter->second.fIsReorgInProgress = false;
}

bool CParallelValidation::QuitReceived(const boost::thread::id this_id, const bool fParallel)
{
    if (fParallel)
    {
        LOCK(cs_blockvalidationthread);
        if (mapBlockValidationThreads.count(this_id))
        {
            if (mapBlockValidationThreads[this_id].fQuit)
            {
                LOG(PARALLEL, "fQuit called - Stopping validation of this block and returning\n");
                return true;
            }
        }
    }
    return false;
}

bool CParallelValidation::ChainWorkHasChanged(const arith_uint256 &nStartingChainWork, bool fSummaryBlock)
{
    if (fSummaryBlock && (chainActive.Tip()->chainWork() != nStartingChainWork))
    {
        LOG(PARALLEL, "Quitting - Chain Work %s is not the same as the starting chain Work %s\n",
            chainActive.Tip()->chainWork().ToString(), nStartingChainWork.ToString());
        return true;
    }
    return false;
}

void CParallelValidation::SetLocks(const bool fParallel)
{
    if (fParallel)
    {
        boost::thread::id this_id(boost::this_thread::get_id());
        {
            LOCK(cs_blockvalidationthread);
            if (mapBlockValidationThreads.count(this_id))
                mapBlockValidationThreads[this_id].pScriptQueue = nullptr;
        }
        // cs_main must be re-locked before returning from ConnectBlock()
        ENTER_CRITICAL_SECTION(cs_main);
    }
}

void CParallelValidation::MarkReorgInProgress(const boost::thread::id this_id, const bool fReorg, const bool fParallel)
{
    if (fParallel)
    {
        LOCK(cs_blockvalidationthread);
        if (mapBlockValidationThreads.count(this_id))
            mapBlockValidationThreads[this_id].fIsReorgInProgress = fReorg;
    }
}

bool CParallelValidation::IsReorgInProgress()
{
    LOCK(cs_blockvalidationthread);
    map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi = mapBlockValidationThreads.begin();
    while (mi != mapBlockValidationThreads.end())
    {
        if ((*mi).second.fIsReorgInProgress)
            return true;
        mi++;
    }
    return false;
}

bool CParallelValidation::BlockExtendsChain(const ConstCBlockRef pblock)
{
    // pblock is null when ActivateBestChain is called without a block, as it is at startup.
    if (!pblock || !IsSummaryBlock(pblock))
        return false;

    LOCK(cs_blockvalidationthread);
    map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi = mapBlockValidationThreads.begin();
    while (mi != mapBlockValidationThreads.end())
    {
        if (pblock->GetBlockHeader().hashPrevBlock == (*mi).second.hash)
            return true;
        mi++;
    }
    return false;
}

void CParallelValidation::UpdateMostWorkOurFork(const CBlockHeader &header)
{
    if (!IsSummaryBlock(header))
        return;

    LOCK(cs_blockvalidationthread);
    map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi = mapBlockValidationThreads.begin();
    while (mi != mapBlockValidationThreads.end())
    {
        // check if this new header connects to this block and if so then update the nMostWorkOurFork
        if ((*mi).second.hash == header.hashPrevBlock && (*mi).second.nMostWorkOurFork < header.nBits)
            (*mi).second.nMostWorkOurFork = header.nBits;
        mi++;
    }
}

uint32_t CParallelValidation::MaxWorkChainBeingProcessed()
{
    uint32_t nMaxWork = 0;
    LOCK(cs_blockvalidationthread);
    map<boost::thread::id, CHandleBlockMsgThreads>::iterator mi = mapBlockValidationThreads.begin();
    while (mi != mapBlockValidationThreads.end())
    {
        if ((*mi).second.nChainWork > nMaxWork && (*mi).second.fSummaryBlock)
            nMaxWork = (*mi).second.nChainWork;
        mi++;
    }
    return nMaxWork;
}

void CParallelValidation::HandleBlockMessage(CNode *pfrom, const string &strCommand, ConstCBlockRef pblock)
{
    const CChainParams &chainparams = Params();
    // Message consistency checking
    // NOTE: consistency checking is handled by checkblock() which is called during
    //       ProcessNewBlock() in HandleBlockMessage.
    if (!PV->HandleBlockMessageHelper(pfrom, strCommand, pblock))
    {
        // The block MUST be either accepted or rejected (API call) into the request manager, it CANNOT
        // just be dropped or the request manager will never be redownloaded.
        CValidationState state;
        CBlockIndex *pindex = nullptr;
        CDiskBlockPos *dbp = nullptr;
        {
            // The block MUST be either accepted or rejected (API call) into the request manager, it CANNOT
            // just be dropped or the request manager will never be redownloaded
            LOG(DAG, "%s(): Did not get validation thread for %s - processing subblock", __func__,
                pblock->GetHash().ToString());

            // If processing accept block fails for a subblock the subblock will automatically go
            // into the dag as an orphan.
            LOCK(cs_main);
            bool ret = ProcessAcceptBlock(pfrom, pblock, state, chainparams, &pindex, dbp);
            if (!ret)
            {
                error("%s: ProcessAcceptBlock FAILED for %s", __func__, pblock->GetHash().ToString());
                return;
            }
        }

        // A subblock stays an orphan until the parent subblocks it names are held. A parent is normally fetched
        // when its header is announced. A node that was not connected at the time misses the announcement, and a
        // node that restarts loses the subblocks it held, because they are kept in memory only. A summary asks
        // only for the subblocks it proves, so an uncle's parents are not covered by that request either, and the
        // summary cannot connect while the uncle is an orphan. Ask the peer that sent the subblock for any parent
        // we do not hold, near the chain tip only. A parent that arrives as an orphan has its own parents asked
        // for the same way.
        const Consensus::Params &consensus = chainparams.GetConsensus();
        if (pfrom && pblock->IsSubblock() &&
            (int64_t)pblock->height > (int64_t)chainActive.Height() - consensus.tailstormEnforceDepth)
        {
            std::vector<CInv> vGetData;
            for (const uint256 &prevhash : GetPrevHashes(pblock->GetBlockHeader()))
            {
                // The summary the subblock is built on is not a subblock. A subblock has at most k - 1 parents.
                if (prevhash != pblock->hashPrevBlock && !tailstormForest.Contains(prevhash) &&
                    vGetData.size() < consensus.tailstorm_k - 1)
                    vGetData.emplace_back(MSG_BLOCK, prevhash);
            }
            if (!vGetData.empty())
            {
                LOG(DAG | NET, "Subblock %s is missing %u parent subblock(s); requesting them from peer=%s\n",
                    pblock->GetHash().ToString(), (unsigned int)vGetData.size(), pfrom->GetLogName());
                requester.AskFor(vGetData, pfrom, objType::SUBBLOCK);
            }
        }

        // If we couldn't get a validation thread and this is a tailstorm
        // tailstorm summary block then just add it directly to the summary
        // block orphan map.
        if (IsTailstormSummaryBlock(pblock))
        {
            LOG(DAG, "%s(): Did not get validation thread for %s - storing summary block orphan", __func__,
                pblock->GetHash().ToString());
            tailstormForest.AddSummaryBlockOrphan(pblock);
        }

        // NOTE: even though at the end of HandleBlockMessage() the following code gets executed
        // we have to run it again because now we have an orphan in the queue and we can run
        // the connect block process with the dag's own set of script check queues and be assured that
        // processing will complete.
        //
        // Check for any orphaned blocks or summary blocks and connected them if possible.
        TailstormPostBlockProcessing(pblock);
    }
}

//  HandleBlockMessage launches a HandleBlockMessageThread.  And HandleBlockMessageThread processes each block and
//  updates the UTXO if the block has been accepted and the tip updated. We cleanup and release the semaphore after
//  the thread has finished.
bool CParallelValidation::HandleBlockMessageHelper(CNode *pfrom, const string &strCommand, ConstCBlockRef pblock)
{
    const uint256 &hash = pblock->GetHash();

    // Indicate that the block was received and is about to be processed. Setting the processing flag
    // prevents us from re-requesting the block during the time it is being processed.
    requester.ProcessingBlock(hash, pfrom);

    if (tailstormForest.Contains(hash)) // Already processed, nothing to do
    {
        requester.MarkBlockAsReceived(hash, pfrom);
        requester.Accepted(CInv(MSG_BLOCK, hash), pfrom);
        return true;
    }

    // Do no process subblocks in PV. We process and connect subblocks in the dag as they must
    // be connected in a single threaded manner against their own independant coins cach
    if (pblock->IsSubblock())
        return false;

    // NOTE: You must not have a cs_main or the cs_forest lock before you aquire the semaphore grant
    // or you can end up deadlocking
    AssertLockNotHeld(cs_main);
    AssertLockNotHeld(tailstormForest.cs_forest);

    // Aquire semaphore grant
    if (IsChainNearlySyncd())
    {
        if (!semThreadCount.try_wait())
        {
            /** The following functionality is for the case when ALL thread queues and grants are in use, meaning
             * somehow an attacker has been able to craft blocks or sustain an attack in such a way as to use up
             * every available script queue thread.
             *  When/If that should occur, we must assume we are under a sustained attack and we will have to make a
             * determination as to which of the currently running threads we should terminate based on the
             * following critera:
             *     1) If all queues are in use and another block arrives, then terminate the running thread
             *        which has the largest block
             */

            {
                LOCK(cs_blockvalidationthread);
                if (pblock->IsSummaryBlock() && (mapBlockValidationThreads.size() >= numScriptCheckQueues.Value()))
                {
                    uint64_t nLargestBlockSize = 0;
                    bool fCompeting = false;
                    map<boost::thread::id, CParallelValidation::CHandleBlockMsgThreads>::iterator miLargestBlock =
                        mapBlockValidationThreads.end();
                    map<boost::thread::id, CParallelValidation::CHandleBlockMsgThreads>::iterator iter =
                        mapBlockValidationThreads.begin();
                    while (iter != mapBlockValidationThreads.end())
                    {
                        // Find largest block where the previous block hash matches. Meaning this is a new block and
                        // it's a competitor to to your block.
                        if ((*iter).second.hashPrevBlock == pblock->GetBlockHeader().hashPrevBlock)
                        {
                            fCompeting = true;
                            if ((*iter).second.nBlockSize > nLargestBlockSize)
                            {
                                nLargestBlockSize = (*iter).second.nBlockSize;
                                miLargestBlock = iter;
                            }
                        }
                        iter++;
                    }

                    // if the new competing block is the biggest or of equal size to the biggest then reject it.
                    if (fCompeting && (nLargestBlockSize <= pblock->GetBlockSize()))
                    {
                        LOG(PARALLEL,
                            "New Block validation terminated - Too many blocks currently being validated: %s\n",
                            hash.ToString());
                        return false;
                    }
                    // Terminate the thread with the largest block.
                    else if (miLargestBlock != mapBlockValidationThreads.end())
                    {
                        LOG(PARALLEL,
                            "Too many blocks being validated, interrupting thread with blockhash %s "
                            "and previous blockhash %s\n",
                            (*miLargestBlock).second.hash.ToString(),
                            (*miLargestBlock).second.hashPrevBlock.ToString());
                        Quit(miLargestBlock);
                    }
                }
            } // We must not hold the lock here because we could be waiting for a grant, below.

            // wait for semaphore grant
            semThreadCount.wait();
        }
    }
    else
    {
        // for IBD just wait for the next available
        semThreadCount.wait();
    }

    // Add a reference here because we are detaching a thread which may run for a long time and
    // we do not want CNode to be deleted if the node should disconnect while we are processing this block.
    //
    // We do not have to take a vNodes lock here as would usually be the case because at this point there
    // will be at least one ref already and we therefore don't have to worry about getting disconnected.
    CNodeRef noderef(pfrom);

    // only launch block validation in a separate thread if PV is enabled.
    if (PV->Enabled() && !ShutdownRequested())
    {
        // Counted from launch, because the thread registers in mapBlockValidationThreads only once it runs
        numLaunchedThreads++;
        boost::thread thread(
            [this, noderef, strCommand, pblock]() mutable
            {
                HandleBlockMessageThread(noderef, strCommand, pblock);
                // Release the node and block before a waiter can see this thread as finished
                noderef = nullptr;
                pblock.reset();
                numLaunchedThreads--;
            });
        thread.detach();
    }
    else
    {
        HandleBlockMessageThread(noderef, strCommand, pblock);
    }
    return true;
}

void HandleBlockMessageThread(CNodeRef noderef, const string strCommand, ConstCBlockRef pblock)
{
    RenameThread("BlockMsg");
    boost::thread::id this_id(boost::this_thread::get_id());
    CNode *pfrom = noderef.get();
    const uint256 &hash = pblock->GetHash();

    try
    {
        int64_t startTime = GetStopwatchMicros();
        CValidationState state;

        PV->InitThread(this_id, pfrom, pblock); // initialize the mapBlockValidationThread entries

        // Process all blocks from whitelisted peers, even if not requested,
        // unless we're still syncing with the network.
        // Such an unrequested block may still be processed, subject to the
        // conditions in AcceptBlock().
        //
        // During block processing, and since txns can be accepted into the mempool during block processing
        // we must allow non-final txns into the mempool until the block has finished processing.
        bool forceProcessing = pfrom->fWhitelisted && !IsInitialBlockDownload();
        const CChainParams &chainparams = Params();
        if (PV->Enabled())
        {
            ProcessSummaryBlock(state, chainparams, pfrom, pblock, forceProcessing, nullptr, IN_PARALLEL);
        }
        else
        {
            // locking cs_main here prevents any other thread from beginning starting a block validation.
            LOCK(cs_main);
            ProcessSummaryBlock(state, chainparams, pfrom, pblock, forceProcessing, nullptr, SINGLE_THREADED);
        }

        // Once the chain is synced we can start tracking thindata and also start writing to the debug log.
        if (!state.IsInvalid() && IsChainSyncd())
        {
            double nValidationTime = (double)(GetStopwatchMicros() - startTime) / 1000000.0;
            if ((strCommand != NetMsgType::BLOCK) &&
                (IsThinBlocksEnabled() || IsGrapheneBlockEnabled() || IsCompactBlocksEnabled()))
            {
                LOG(THIN | GRAPHENE | CMPCT,
                    "Processed Block %s reconstructed from (%s) in %.2f seconds, peer:%s  result: %s\n",
                    hash.ToString(), strCommand, (double)(GetStopwatchMicros() - startTime) / 1000000.0,
                    pfrom->GetLogName(), state.GetLogString());

                if (strCommand == NetMsgType::GRAPHENEBLOCK || strCommand == NetMsgType::GRAPHENETX)
                    graphenedata.UpdateValidationTime(nValidationTime);
                else if (strCommand == NetMsgType::CMPCTBLOCK || strCommand == NetMsgType::BLOCKTXN)
                    compactdata.UpdateValidationTime(nValidationTime);
                else
                    thindata.UpdateValidationTime(nValidationTime);
            }
            else
            {
                LOG(THIN | GRAPHENE | CMPCT, "Processed Regular Block %s in %.2f seconds, peer:%s  result: %s\n",
                    hash.ToString(), (double)(GetStopwatchMicros() - startTime) / 1000000.0, pfrom->GetLogName(),
                    state.GetLogString());
            }
        }

        // When we request a thin type block we may get back a regular block if it is smaller than
        // either of the former.  Therefore we have to remove the thintype block in flight and any
        // associated data.
        thinrelay.ClearAllBlockData(pfrom, hash);

        // Increment block counter
        pfrom->firstBlock += 1;

        // If chain is nearly caught up then flush the state after a block is finished processing and the
        // performance timings have been updated.  This way we don't include the flush time in our time to
        // process the block advance the tip.
        if (IsChainNearlySyncd())
            FlushStateToDisk(state, FLUSH_STATE_ALWAYS);


        // Perform tailstorm related function for connecting orphans and initiating
        // potential re-orgs.
        //
        // Check for any orphaned blocks or summary blocks and connect them if possible.
        TailstormPostBlockProcessing(pblock);
    }
    catch (const std::exception &e)
    {
        LOGA("Exception thrown in PV thread: %s\n", e.what());
    }

    // Use a separate try catch block here.  In the event that the upper block throws an exception we'll still be
    // able to clean up the semaphore, tracking map and node reference.
    try
    {
        // release the semaphore.
        PV->Post();

        // Clear thread data - this must be done before the thread completes or else some other new
        // thread may grab the same thread id and we would end up deleting the entry for the new thread instead.
        //
        // Furthermore this step must also be done as the last step of this thread.
        // otherwise, shutdown could proceed before the validation thread has entirely completed.
        PV->Erase(this_id);
    }
    catch (const std::exception &e)
    {
        LOGA("Exception thrown in PV thread while cleaning up: %s\n", e.what());
    }
}


// for newly mined block validation, return the first queue not in use.
CCheckQueue<CScriptCheck> *CParallelValidation::GetScriptCheckQueue()
{
    while (true)
    {
        {
            LOCK(cs_blockvalidationthread);

            for (unsigned int i = 0; i < vQueues.size(); i++)
            {
                auto pqueue(vQueues[i]);

                if (pqueue->IsIdle())
                {
                    bool inUse = false;
                    map<boost::thread::id, CParallelValidation::CHandleBlockMsgThreads>::iterator iter =
                        mapBlockValidationThreads.begin();
                    while (iter != mapBlockValidationThreads.end())
                    {
                        if ((*iter).second.pScriptQueue == pqueue)
                        {
                            inUse = true;
                            break;
                        }
                        iter++;
                    }
                    if (!inUse)
                    {
                        pqueue->Quit(false); // set to false because it still may be set to true from last run.

                        // Only assign a pqueue to a validation thread if a validation thread is actually running.
                        // When mining or when the node is first starting there will be no validation threads so we
                        // don't want to assign a pqueue here if that is the case.
                        boost::thread::id this_id(boost::this_thread::get_id());
                        if (mapBlockValidationThreads.count(this_id))
                            mapBlockValidationThreads[this_id].pScriptQueue = pqueue;

                        LOG(PARALLEL, "next scriptqueue not in use is %d\n", i);
                        return pqueue;
                    }
                }
            }
        }

        LOG(PARALLEL, "Sleeping 50 millis\n");
        MilliSleep(50);
    }
}
