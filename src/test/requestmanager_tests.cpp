// Copyright (c) 2016-2026 The Bitcoin Unlimited Developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "blockrelay/blockrelay_common.h"
#include "blockrelay/graphene.h"
#include "blockrelay/thinblock.h"
#include "bloom.h"
#include "chainparams.h"
#include "daa.h"
#include "dosman.h"
#include "main.h"
#include "miner.h"
#include "net.h"
#include "pow.h"
#include "primitives/block.h"
#include "protocol.h"
#include "random.h"
#include "requestManager.h"
#include "serialize.h"
#include "streams.h"
#include "txmempool.h"
#include "uint256.h"
#include "unlimited.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation/dag.h"
#include "validation/parallel.h"
#include "validation/tailstorm.h"
#include "validation/validation.h"
#include "version.h"

#include "test/test_nexa.h"
#include "test/testutil.h"

#include <algorithm>
#include <atomic>
#include <boost/test/unit_test.hpp>
#include <sstream>
#include <string>

extern CTweak<uint64_t> grapheneMaxVersionSupported;
extern CTweak<unsigned int> txRetryInterval;
extern std::atomic<int> nSyncStarted;

class CRequestManagerTest
{
private:
    CRequestManager *_rman;

public:
    CRequestManagerTest(CRequestManager *r) { _rman = r; }
    std::map<uint256, CUnknownObj> GetMapTxnToAdd() { return _rman->mapTxnToAdd; }
    std::map<uint256, CUnknownObj> GetMapBlkToAdd() { return _rman->mapBlkToAdd; }
    std::map<uint256, CUnknownObj> GetMapTxnInfo() { return _rman->mapTxnInfo; }
    std::map<uint256, CUnknownObj> GetMapBlkInfo() { return _rman->mapBlkInfo; }
    std::set<uint256> GetSetDeleter() { return _rman->setDeleter; }
    std::set<uint256> GetSetBlockDeleter() { return _rman->setBlockDeleter; }
    std::map<NodeId, CRequestManagerNodeState> GetNodeState() { return _rman->mapRequestManagerNodeState; }
    uint64_t GetTxnRequestCount() { return _rman->nTxnRequestCount.load(); }

    void SetTxnRate(uint64_t rate)
    {
        _rman->nApproximateTxnPerSec.store(rate);
        _rman->nLastCheckForTPS.store(GetTimeMillis());
    }

    void CleanupTxnRequests()
    {
        LOCK(_rman->cs_objDownloader);
        std::map<uint256, CUnknownObj> pending;
        _rman->GetTxnRequests(pending);
        _rman->CheckIfNewSource(pending, _rman->mapTxnInfo);
        _rman->AddNewTxnRequests(pending);
        _rman->Cleanup();
        _rman->RunTxnDeleter(pending);
    }

    void ClearMapBlkToAdd()
    {
        LOCK(_rman->cs_addBlock);
        _rman->mapBlkToAdd.clear();
    }

    void ClearNodeState(int id) { _rman->mapRequestManagerNodeState[id].vBlocksInFlight.clear(); }
    void SendTxnReRequests()
    {
        LOCK(_rman->cs_objDownloader);
        _rman->SendTxnRequests(_rman->mapTxnInfo);
    }
    void Cleanup(const CInv &inv) { _rman->cleanup(inv); }
};

// Used for accessing private data for a node
class CResetDisconnectForTest
{
public:
    void ResetDisconnect(CNode &node) { node.fDisconnect = false; }
};

// Cleanup all maps and queues
static void CleanupAll(std::vector<CNode *> &vPeers)
{
    for (auto pnode : vPeers)
    {
        thinrelay.ClearAllBlocksToReconstruct(pnode->GetId());
        thinrelay.ClearAllBlocksInFlight(pnode->GetId());
        thinrelay.RemovePeers(pnode);

        ClearPriorityQueues(pnode);
        pnode->vSendMsg.clear();
        pnode->vLowPrioritySendMsg.clear();
    }
    requester.MapBlocksInFlightClear();

    BOOST_CHECK_EQUAL(vPriorityRecvQ.size(), 0);
    BOOST_CHECK_EQUAL(vPrioritySendQ.size(), 0);
}

// Return the netmessage string for a block/xthin/graphene request
static std::string NetMessage(CLockSwapQ<CSerializeData> &_vSendMsg)
{
    if (_vSendMsg.size() == 0)
        return "none";

    CInv inv_result;
    CSerializeData data;
    if (!_vSendMsg.pop_front(data))
    {
        return "none";
    }
    std::string ssData(data.begin(), data.end());
    std::string ss(ssData.begin() + 4, ssData.begin() + 16);

    // Remove whitespace
    ss.erase(std::remove(ss.begin(), ss.end(), '\000'), ss.end());

    // if it's a getdata then we need to find out what type
    if (ss == "getdata")
    {
        CDataStream ssInv(SER_NETWORK, PROTOCOL_VERSION);
        ssInv.insert(ssInv.begin(), ssData.begin() + 25, ssData.begin() + 61);

        CInv inv;
        ssInv >> inv;

        if (inv.type == MSG_BLOCK)
            return "getdata";

        else if (inv.type == MSG_CMPCT_BLOCK)
            return "cmpctblock";
        else
            return "nothing";
    }
    return ss;
}

static void ClearThinBlocksInFlight(CNode &node, CInv &inv) { thinrelay.ClearBlockInFlight(node.GetId(), inv.hash); }

// Release queued references before a stack node is destroyed.
static void ClearPrioritySendReferences(CNode &node)
{
    LOCK(cs_prioritySendQ);
    for (auto it = vPrioritySendQ.begin(); it != vPrioritySendQ.end();)
    {
        if (it->get() == &node)
            it = vPrioritySendQ.erase(it);
        else
            ++it;
    }
}

BOOST_FIXTURE_TEST_SUITE(requestmanager_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(blockrequest_tests)
{
    // Test the requesting of blocks/graphenblocks/thinblocks with varying node configurations.
    // This tests all the code paths within RequestBlock() in the request manager.

    // create dummy test addrs
    CAddress addr_xthin(ipaddress(0xa0b0c001, 10000));
    CAddress addr_graphene(ipaddress(0xa0b0c002, 10001));
    CAddress addr_cmpct(ipaddress(0xa0b0c003, 10002));
    CAddress addr_none(ipaddress(0xa0b0c004, 10003));

    // create nodes
    CNode dummyNodeXthin(INVALID_SOCKET, addr_xthin, "", true);
    CNode dummyNodeGraphene(INVALID_SOCKET, addr_graphene, "", true);
    CNode dummyNodeCmpct(INVALID_SOCKET, addr_cmpct, "", true);
    CNode dummyNodeNone(INVALID_SOCKET, addr_none, "", true);
    dummyNodeXthin.nVersion = MIN_PEER_PROTO_VERSION;
    SetConnected(dummyNodeXthin);
    dummyNodeXthin.nServices |= NODE_XTHIN;
    dummyNodeXthin.nServices &= ~NODE_GRAPHENE;
    dummyNodeXthin.fSupportsCompactBlocks = false;
    dummyNodeXthin.id = 1;
    dummyNodeGraphene.nVersion = MIN_PEER_PROTO_VERSION;
    SetConnected(dummyNodeGraphene);
    dummyNodeGraphene.nServices |= NODE_GRAPHENE;
    dummyNodeGraphene.nServices &= ~NODE_XTHIN;
    dummyNodeGraphene.fSupportsCompactBlocks = false;
    dummyNodeGraphene.id = 2;
    // This dummy node does not exchange a simulated extversion so jam in graphene supported version.
    dummyNodeGraphene.negotiatedGrapheneVersion = grapheneMaxVersionSupported.Value();
    dummyNodeCmpct.nVersion = MIN_PEER_PROTO_VERSION;
    SetConnected(dummyNodeCmpct);
    dummyNodeCmpct.nServices &= ~NODE_GRAPHENE;
    dummyNodeCmpct.nServices &= ~NODE_XTHIN;
    dummyNodeCmpct.fSupportsCompactBlocks = true;
    dummyNodeCmpct.id = 3;
    dummyNodeNone.nVersion = MIN_PEER_PROTO_VERSION;
    SetConnected(dummyNodeNone);
    dummyNodeNone.nServices &= ~NODE_GRAPHENE;
    dummyNodeNone.nServices &= ~NODE_XTHIN;
    dummyNodeNone.fSupportsCompactBlocks = false;
    dummyNodeNone.id = 4;

    // Add to vNodes
    vNodes.push_back(&dummyNodeXthin);
    vNodes.push_back(&dummyNodeGraphene);
    vNodes.push_back(&dummyNodeCmpct);
    vNodes.push_back(&dummyNodeNone);

    // Initialize Nodes
    GetNodeSignals().InitializeNode(&dummyNodeXthin);
    GetNodeSignals().InitializeNode(&dummyNodeGraphene);
    GetNodeSignals().InitializeNode(&dummyNodeCmpct);
    GetNodeSignals().InitializeNode(&dummyNodeNone);

    // Create basic Inv for requesting blocks. This simulates an entry in the request manager for a block
    // download.
    uint256 hash = InsecureRand256();
    uint256 randhash = InsecureRand256();
    CInv inv(MSG_BLOCK, hash);
    CInv inv_cmpct(MSG_CMPCT_BLOCK, hash);

    uint64_t nTime = GetTime();
    dosMan.ClearBanned();

    /** Block in flight tests */
    // Try to add the same block twice which will fail the second attempt.
    // We should only be allowed one unique thintype block in flight
    thinrelay.AddBlockInFlight(&dummyNodeGraphene, hash, NetMsgType::GRAPHENEBLOCK);
    BOOST_CHECK(!thinrelay.AreTooManyBlocksInFlight());
    BOOST_CHECK(!thinrelay.AddBlockInFlight(&dummyNodeGraphene, hash, NetMsgType::GRAPHENEBLOCK));

    // Add 4 more blocks in flight
    thinrelay.AddBlockInFlight(&dummyNodeGraphene, GetRandHash(), NetMsgType::GRAPHENEBLOCK);
    thinrelay.AddBlockInFlight(&dummyNodeGraphene, GetRandHash(), NetMsgType::GRAPHENEBLOCK);
    thinrelay.AddBlockInFlight(&dummyNodeGraphene, GetRandHash(), NetMsgType::GRAPHENEBLOCK);
    thinrelay.AddBlockInFlight(&dummyNodeGraphene, GetRandHash(), NetMsgType::GRAPHENEBLOCK);
    BOOST_CHECK(!thinrelay.AreTooManyBlocksInFlight());

    // Add more which to the max blocks in flight. A call to TooManyBlocksInFlight() will now
    // return false.
    for (size_t i = 5; i < thinrelay.MAX_THINTYPE_BLOCKS_IN_FLIGHT; i++)
        BOOST_CHECK(thinrelay.AddBlockInFlight(&dummyNodeGraphene, GetRandHash(), NetMsgType::GRAPHENEBLOCK));
    BOOST_CHECK(thinrelay.AreTooManyBlocksInFlight());

    // Try to add one beyond the maximum which should fail
    BOOST_CHECK(!thinrelay.AddBlockInFlight(&dummyNodeGraphene, GetRandHash(), NetMsgType::GRAPHENEBLOCK));
    CleanupAll(vNodes);


    // Test the General Case: Chain synced, graphene ON, Thinblocks ON, Cmpct ON
    // This should return a Graphene block.
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeXthin.vSendMsg) == "get_xthin");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeCmpct, inv_cmpct, objType::BLOCK) == true);
    // TODO: compact block requests are done through getdata and so can not be requested with priority.
    BOOST_CHECK(NetMessage(dummyNodeCmpct.vLowPrioritySendMsg) == "cmpctblock");
    thinrelay.ClearBlockRelayTimer(inv_cmpct.hash);
    CleanupAll(vNodes);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    // TODO: full block requests are done through getdata and so can not be requested with priority.
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Test the General Case: Chain synced, graphene ON, Thinblocks ON, Cmpct ON
    // This should return a Graphene block.
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeXthin.vSendMsg) == "get_xthin");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeCmpct, inv_cmpct, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeCmpct.vLowPrioritySendMsg) == "cmpctblock");
    thinrelay.ClearBlockRelayTimer(inv_cmpct.hash);
    CleanupAll(vNodes);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Thin timer disabled: Chain synced, graphene ON, Thinblocks OFF, Cmpct ON
    // Although the timer would have been on because one relay type was off, here we explicity turn off
    // the timer. We should still be able to request a Graphene, or Cmpct or regular block
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", true);
    SetArg("-preferential-timer", "0");
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    // This test would generally cause a request for a "get_xthin", however xthins is not on and
    // the timer is off which results in a full block request.
    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeXthin.vLowPrioritySendMsg) == "getdata");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeCmpct, inv_cmpct, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeCmpct.vLowPrioritySendMsg) == "cmpctblock");
    thinrelay.ClearBlockRelayTimer(inv_cmpct.hash);
    CleanupAll(vNodes);

    inv.type = MSG_BLOCK;
    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");
    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);
    SetArg("-preferential-timer", "10000"); // reset from 0

    // Chain NOT synced with any nodes, graphene ON, Thinblocks ON, Cmpct ON
    IsChainNearlySyncdSet(false);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeXthin.vLowPrioritySendMsg) == "getdata");

    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vLowPrioritySendMsg) == "getdata");

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd: No graphene nodes, No Thinblock nodes, No Cmpct nodes, Thinblocks OFF, Graphene OFF, CMPCT OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    ClearThinBlocksInFlight(dummyNodeNone, inv);
    requester.MapBlocksInFlightClear();
    thinrelay.RemovePeers(&dummyNodeNone);
    CleanupAll(vNodes);

    // Chains IS sync'd: HAVE graphene nodes, NO Thinblock nodes, No Cmpt nodes, Graphene OFF, Thinblocks OFF,
    // Compactblocks OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, NO Thinblock nodes, No Cmpt nodes, Graphene OFF, Thinblocks ON, Cmpctblocks
    // OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, NO Thinblock nodes, No Cmpt nodes, Graphene OFF, Thinblocks OFF,
    // Cmpctblocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd, HAVE graphene nodes, NO Thinblock nodes, No Cmpct nodes, Graphene OFF, Thinblocks ON,
    // Cmpctblocks OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd, HAVE graphene nodes, NO Thinblock nodes, No Cmpct nodes, Graphene OFF, Thinblocks ON,
    // Cmpctblocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd, HAVE graphene nodes, NO Thinblock nodes, No Cmpct nodes, Graphene OFF, Thinblocks OFF,
    // Cmpctblocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, HAVE Thinblock nodes, No Cmpct Nodes, Thinblocks OFF, Graphene ON, Cmpct
    // blocks OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, HAVE Thinblock nodes, No Cmpct Nodes, Thinblocks OFF, Graphene ON, Cmpct
    // blocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd, NO graphene nodes, HAVE Thinblock nodes, No Cmpct Nodes, Thinblocks OFF, Graphene OFF, Cmpct
    // blocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd, NO graphene nodes, HAVE Thinblock nodes, No Cmpct Nodes, Thinblocks OFF, Graphene OFF, Cmpct
    // blocks OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);


    // Chains IS sync'd,  NO graphene nodes, NO Thinblock nodes, No Cmpctblock nodes, Thinblocks OFF, Graphene ON, Cmpt
    // blocks OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, NO Thinblock nodes, No Cmpctblock nodes, Thinblocks OFF, Graphene ON, Cmpt
    // blocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, NO Thinblock nodes, No Cmpctblock nodes, Thinblocks ON, Graphene ON, Cmpt
    // blocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, NO Thinblock nodes, No Cmpctblock nodes, Thinblocks ON, Graphene ON, Cmpt
    // blocks OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd, HAVE graphene nodes, NO Thinblock nodes, No Cmpct nodes, Thinblocks ON, Graphene ON, Cmpct
    // blocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd, HAVE graphene nodes, NO Thinblock nodes, No Cmpct nodes, Thinblocks OFF, Graphene ON, Cmpct
    // blocks ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd, HAVE graphene nodes, NO Thinblock nodes, No Cmpct nodes, Thinblocks OFF, Graphene ON, Cmpct
    // blocks OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  HAVE graphene nodes, HAVE Thinblock nodes, Thinblocks ON, Graphene ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");

    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, HAVE Thinblock nodes, No Cmpct Nodes, Thinblocks ON, Graphene OFF, Cmpct
    // OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeXthin.vSendMsg) == "get_xthin");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, HAVE Thinblock nodes, No Cmpct Nodes, Thinblocks ON, Graphene ON, Cmpct ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeXthin.vSendMsg) == "get_xthin");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, No Thinblock nodes, Have Cmpct Nodes, Thinblocks OFF, Graphene OFF, Cmpct
    // ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeCmpct, inv_cmpct, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeCmpct.vLowPrioritySendMsg) == "cmpctblock");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    // Chains IS sync'd,  NO graphene nodes, No Thinblock nodes, Have Cmpct Nodes, Thinblocks ON, Graphene ON, Cmpct ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeCmpct, inv_cmpct, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeCmpct.vLowPrioritySendMsg) == "cmpctblock");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);


    /******************************
     * Check full blocks are downloaded when no block announcements come from a graphene, thinblock or cmpct peer.
     * The timers in this case will be disabled so we will immediately download a full block.
     */

    // Chains IS sync'd,  HAVE graphene nodes, HAVE Thinblock nodes, Have Cmpct node, Thinblocks ON, Graphene ON, Cmpct
    // ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);


    /******************************
     * Check full blocks are downloaded when graphene is off but thin type timer is exceeded
     */

    // Chains IS sync'd,  HAVE graphene nodes, HAVE Thinblock nodes, Have Cmpct nodes, Graphene OFF, Thinblocks ON,
    // Cmpct ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    // Set mocktime
    nTime = GetTime();
    SetMockTime(nTime);

    // The first request should fail but the xthin timer should be triggered
    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == false);

    // Now move the clock ahead so that the timer is exceeded and we should now
    // download a full block
    SetMockTime(nTime + 20);
    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);


    /******************************
     * Check a full block is downloaded when Graphene timer is exceeded but then we get an announcement
     * from a graphene peer (thinblocks is OFF), and then request from that graphene peer before we
     * request from any others.
     */

    // Chains IS sync'd,  HAVE graphene nodes, HAVE Thinblock nodes, Thinblocks OFF, Graphene ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", false);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    // Set mocktime
    nTime = GetTime();
    SetMockTime(nTime);

    // The first request should fail but the timers should be triggered for graphene
    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == false);

    // Now move the clock ahead so that the timer is exceeded and we should now
    // download a full block
    SetMockTime(nTime + 20);
    randhash = InsecureRand256();
    thinrelay.AddBlockInFlight(&dummyNodeGraphene, randhash, NetMsgType::GRAPHENEBLOCK);
    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeGraphene.vLowPrioritySendMsg) == "getdata");

    CleanupAll(vNodes);

    /******************************
     * Check another graphene block is downloaded when Graphene timer is exceeded and then we get an announcement
     * from a graphene peer (thinblocks is ON), and then request from that graphene peer before we
     * request from any others.
     * However this time we already have a grapheneblock in flight but we end up downloading another graphene block
     * because we haven't exceeded the limit on number of thintype blocks in flight.
     * Then proceed to request more thintype blocks until the limit is exceeded.
     */

    // Chains IS sync'd,  HAVE graphene nodes, HAVE Thinblock nodes, Thinblocks ON, Graphene ON, Cmpct OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", true);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", false);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    // Set mocktime
    nTime = GetTime();
    SetMockTime(nTime);

    // The first request should succeed as should successive requests up until the limit of thintype requests in flight
    inv.hash = InsecureRand256();
    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
    BOOST_CHECK(dummyNodeGraphene.vSendMsg.size() == 1);

    // Fill it up the rest of the way
    for (size_t i = 2; i < thinrelay.MAX_THINTYPE_BLOCKS_IN_FLIGHT; i++)
    {
        inv.hash = InsecureRand256();
        BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == true);
        BOOST_CHECK(dummyNodeGraphene.vSendMsg.size() == i);
    }

    // Now move the clock ahead so that the timers are exceeded and we should now
    // download an xthin
    SetMockTime(nTime + 20);
    {
        dummyNodeXthin.vSendMsg.clear();
    }
    inv.hash = InsecureRand256();
    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(dummyNodeXthin.vSendMsg.size() == 1);

    // Try to send another block. It should fail to send as it's above the limit of thintype blocks in flight.
    inv.hash = InsecureRand256();
    BOOST_CHECK(requester.RequestBlock(&dummyNodeGraphene, inv, objType::BLOCK) == false);
    BOOST_CHECK(dummyNodeGraphene.vSendMsg.size() == thinrelay.MAX_THINTYPE_BLOCKS_IN_FLIGHT - 1);

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    /******************************
     * Check a Xthin is is downloaded when thinblock timer is exceeded but then we get an announcement
     * from a thinblock peer, and then request from that thinblock peer before we request from any others.
     */

    // Chains IS sync'd,  HAVE graphene nodes, HAVE Thinblock nodes, Thinblocks ON, Graphene OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    // Set mocktime
    nTime = GetTime();
    SetMockTime(nTime);

    // The first request should fail but the timers should be triggered for xthin
    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == false);

    // Now move the clock ahead so that the timer is exceeded and we should now
    // download a full block
    SetMockTime(nTime + 20);
    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeXthin.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    /******************************
     * Check a Xthin is is downloaded when thinblock timer is exceeded but then we get an announcement
     * from a thinblock peer, and then request from that thinblock peer before we request from any others.
     * However this time we already have an xthin in flight for this peer so we end up downloading a full block.
     */

    // Chains IS sync'd,  HAVE graphene nodes, HAVE Thinblock nodes, Thinblocks ON, Graphene OFF
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddPeers(&dummyNodeNone);

    // Set mocktime
    nTime = GetTime();
    SetMockTime(nTime);

    // The first request should fail but the timers should be triggered for xthin
    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == false);

    // Now move the clock ahead so that the timer is exceeded and we should now
    // download a full block
    SetMockTime(nTime + 20);
    randhash = InsecureRand256();
    thinrelay.AddBlockInFlight(&dummyNodeXthin, randhash, NetMsgType::XTHINBLOCK);
    BOOST_CHECK(requester.RequestBlock(&dummyNodeXthin, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeXthin.vLowPrioritySendMsg) == "getdata");


    thinrelay.ClearBlockRelayTimer(inv.hash);
    CleanupAll(vNodes);

    /******************************
     * Check a full block is is downloaded when thinblock timer is exceeded but then we get an announcement
     * from a cmpctblock peer, and then request from that cmpctnblock peer before we request from any others.
     * However this time we already have an cmpctblk in flight for this peer so we end up downloading a full block.
     */

    // Chains IS sync'd,  HAVE graphene nodes, HAVE Thinblock nodes, Have Cmpct nodes, Thinblocks OFF, Graphene OFF,
    // Cmpct ON
    IsChainNearlySyncdSet(true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", true);
    SetBoolArg("-use-compactblocks", true);
    thinrelay.AddPeers(&dummyNodeGraphene);
    thinrelay.AddPeers(&dummyNodeXthin);
    thinrelay.AddCompactBlockPeer(&dummyNodeCmpct);
    thinrelay.AddPeers(&dummyNodeNone);

    // Set mocktime
    nTime = GetTime();
    SetMockTime(nTime);

    // The first request should fail but the timers should be triggered for cmpctblock
    BOOST_CHECK(requester.RequestBlock(&dummyNodeNone, inv, objType::BLOCK) == false);

    // Now move the clock ahead so that the timer is exceeded and we should now
    // download a full block
    SetMockTime(nTime + 20);
    randhash = InsecureRand256();
    thinrelay.AddBlockInFlight(&dummyNodeCmpct, randhash, NetMsgType::CMPCTBLOCK);
    BOOST_CHECK(requester.RequestBlock(&dummyNodeCmpct, inv, objType::BLOCK) == true);
    BOOST_CHECK(NetMessage(dummyNodeCmpct.vLowPrioritySendMsg) == "getdata");

    thinrelay.ClearBlockRelayTimer(inv.hash);
    ClearThinBlocksInFlight(dummyNodeNone, inv);
    requester.MapBlocksInFlightClear();
    thinrelay.RemovePeers(&dummyNodeNone);
    CleanupAll(vNodes);

    /******************************
     * Check for block download timeouts from both Full blocks and Subblocks as well as a mix of the two
     */
    {
        // Chains IS sync'd: No graphene nodes, No Thinblock nodes, No Cmpct nodes, Thinblocks OFF, Graphene OFF, CMPCT
        // OFF
        IsChainNearlySyncdSet(true);
        SetBoolArg("-use-grapheneblocks", false);
        SetBoolArg("-use-thinblocks", false);
        SetBoolArg("-use-compactblocks", false);
        thinrelay.AddPeers(&dummyNodeNone);

        CRequestManager rman;
        CRequestManagerTest rman_access(&rman);
        std::map<NodeId, CRequestManagerNodeState> RmanNodeState = rman_access.GetNodeState();

        uint256 hash_block = GetRandHash();
        CInv inv_block(MSG_BLOCK, hash_block);
        rman.InitializeNodeState(dummyNodeNone.GetId());

        // make a new block request and check for proper disconnect timeout
        rman.AskFor(inv_block, &dummyNodeNone, objType::BLOCK);
        BOOST_CHECK(rman.RequestBlock(&dummyNodeNone, inv_block, objType::BLOCK) == true);
        BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

        auto consensusParams = Params().GetConsensus();
        int64_t nNow = GetStopwatchMicros();
        int64_t nNewMocktime = nNow / 1000000;
        SetMockTime(nNewMocktime);
        rman.DisconnectOnDownloadTimeout(&dummyNodeNone, consensusParams, nNow);
        BOOST_CHECK(!dummyNodeNone.IsDisconnecting()); // node should NOT be disconnected

        // Set the mocktime to the download timeout limit and the node should not disconnect.
        nNewMocktime += (rman.BlockDownloadTimeout() / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;
        rman.DisconnectOnDownloadTimeout(&dummyNodeNone, consensusParams, nNow);
        BOOST_CHECK(!dummyNodeNone.IsDisconnecting()); // node should NOT be disconnected


        // Set the mocktime to beyond the download timeout and the node should disconnect.
        nNewMocktime += ((rman.BlockDownloadTimeout() + 1000000) / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;
        rman.DisconnectOnDownloadTimeout(&dummyNodeNone, consensusParams, nNow);
        BOOST_CHECK(dummyNodeNone.IsDisconnecting()); // node should now be disconnected


        // Check disconnect timeout for a subblock only
        CResetDisconnectForTest resetnode;
        resetnode.ResetDisconnect(dummyNodeNone);
        rman_access.ClearNodeState(dummyNodeNone.GetId());
        rman.MapBlocksInFlightClear();

        // make a new SUBBLOCK request and check for proper disconnect timeout
        rman.AskFor(inv_block, &dummyNodeNone, objType::SUBBLOCK);
        BOOST_CHECK(rman.RequestBlock(&dummyNodeNone, inv_block, objType::SUBBLOCK) == true);
        BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeNone.GetId()].vBlocksInFlight.size() == 1);

        nNow = GetStopwatchMicros();
        nNewMocktime = nNow / 1000000;
        SetMockTime(nNewMocktime);
        rman.DisconnectOnDownloadTimeout(&dummyNodeNone, consensusParams, nNow);
        BOOST_CHECK(!dummyNodeNone.IsDisconnecting()); // node should NOT be disconnected

        // Set the mocktime to the download timeout limit and the node should not disconnect.
        nNewMocktime += (rman.BlockDownloadTimeout() / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;
        rman.DisconnectOnDownloadTimeout(&dummyNodeNone, consensusParams, nNow);
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(!dummyNodeNone.IsDisconnecting()); // node should NOT be disconnected
        BOOST_CHECK(RmanNodeState[dummyNodeNone.GetId()].vBlocksInFlight.size() == 1);

        // Set the mocktime to beyond the download timeout and the node should disconnect.
        nNewMocktime += ((rman.BlockDownloadTimeout() + 1000000) / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;
        rman.DisconnectOnDownloadTimeout(&dummyNodeNone, consensusParams, nNow);
        // After checking the node for a disconnect the subblock should have been removed from the
        // list since it was over the limit, even though a disconnect was not issued.
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeNone.GetId()].vBlocksInFlight.size() == 0);
        BOOST_CHECK(!dummyNodeNone.IsDisconnecting()); // node should NOT be disconnected


        // Check disconnect timeout for a subblock followed by a full block
        //
        // make a new BLOCK request which follows the last subblock request. We should now have
        // two items in the queued request list with the subblock coming first and the block second.
        resetnode.ResetDisconnect(dummyNodeNone);
        rman_access.ClearNodeState(dummyNodeNone.GetId());
        rman.MapBlocksInFlightClear();

        rman.AskFor(inv_block, &dummyNodeNone, objType::SUBBLOCK);
        BOOST_CHECK(rman.RequestBlock(&dummyNodeNone, inv_block, objType::SUBBLOCK) == true);
        BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeNone.GetId()].vBlocksInFlight.size() == 1);

        uint256 hash_block2 = GetRandHash();
        CInv inv_block2(MSG_BLOCK, hash_block2);
        nNewMocktime += 10;
        SetMockTime(nNewMocktime);
        rman.AskFor(inv_block2, &dummyNodeNone, objType::BLOCK);
        BOOST_CHECK(rman.RequestBlock(&dummyNodeNone, inv_block2, objType::BLOCK) == true);
        BOOST_CHECK(NetMessage(dummyNodeNone.vLowPrioritySendMsg) == "getdata");

        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeNone.GetId()].vBlocksInFlight.size() == 2);


        // Set the mocktime to beyond the download timeout and the node should NOT disconnect because
        // the first block in the list is a subblock. This subblock however, should now have been removed
        // from the list so that the next time we check we'll get the BLOCK at the top of the list.
        nNewMocktime += ((rman.BlockDownloadTimeout() + (1000000 * 11)) / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;
        rman.DisconnectOnDownloadTimeout(&dummyNodeNone, consensusParams, nNow);
        // After checking the node for a disconnect the subblock should have been removed from the
        // list since it was over the limit, even though a disconnect was not issued.
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeNone.GetId()].vBlocksInFlight.size() == 1);
        BOOST_CHECK(!dummyNodeNone.IsDisconnecting()); // node should NOT be disconnected

        // Run the disconnect logic the second time and we should trigger the disconnect
        rman.DisconnectOnDownloadTimeout(&dummyNodeNone, consensusParams, nNow);
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeNone.GetId()].vBlocksInFlight.size() == 1);
        BOOST_CHECK(dummyNodeNone.IsDisconnecting()); // node should NOT be disconnected
    }
    /******************************
     * Check for block download timeouts for Subblocks with graphene blocks enabled so we can check
     * that all thinblock data gets cleared out but a disconnect does not happen.
     */
    {
        // Chains IS sync'd: Graphene enabled, No Thinblock nodes, No Cmpct nodes, Thinblocks OFF, Graphene OFF, CMPCT
        // OFF
        IsChainNearlySyncdSet(true);
        SetBoolArg("-use-grapheneblocks", true);
        SetBoolArg("-use-thinblocks", false);
        SetBoolArg("-use-compactblocks", false);
        thinrelay.AddPeers(&dummyNodeGraphene);

        CRequestManager rman;
        CRequestManagerTest rman_access(&rman);
        std::map<NodeId, CRequestManagerNodeState> RmanNodeState = rman_access.GetNodeState();

        uint256 hash_block = GetRandHash();
        CInv inv_block(MSG_BLOCK, hash_block);
        rman.InitializeNodeState(dummyNodeGraphene.GetId());

        // make a new block request and check for proper disconnect timeout

        auto consensusParams = Params().GetConsensus();
        int64_t nNow = GetStopwatchMicros();
        int64_t nNewMocktime = nNow / 1000000;


        // Set the mocktime to beyond the download timeout and the node should disconnect.
        nNewMocktime += ((rman.BlockDownloadTimeout() + 1000000) / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;

        // Check disconnect timeout for a subblock only
        CResetDisconnectForTest resetnode;
        resetnode.ResetDisconnect(dummyNodeGraphene);
        rman_access.ClearNodeState(dummyNodeGraphene.GetId());
        rman.MapBlocksInFlightClear();

        // make a new SUBBLOCK request and check for proper disconnect timeout
        rman.AskFor(inv_block, &dummyNodeGraphene, objType::SUBBLOCK);
        BOOST_CHECK(rman.RequestBlock(&dummyNodeGraphene, inv_block, objType::SUBBLOCK) == true);
        BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeGraphene.GetId()].vBlocksInFlight.size() == 1);

        nNow = GetStopwatchMicros();
        nNewMocktime = nNow / 1000000;
        SetMockTime(nNewMocktime);
        rman.DisconnectOnDownloadTimeout(&dummyNodeGraphene, consensusParams, nNow);
        BOOST_CHECK(!dummyNodeGraphene.IsDisconnecting()); // node should NOT be disconnected

        // Set the mocktime to the download timeout limit and the node should not disconnect.
        nNewMocktime += (rman.BlockDownloadTimeout() / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;
        rman.DisconnectOnDownloadTimeout(&dummyNodeGraphene, consensusParams, nNow);
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(!dummyNodeGraphene.IsDisconnecting()); // node should NOT be disconnected
        BOOST_CHECK(RmanNodeState[dummyNodeGraphene.GetId()].vBlocksInFlight.size() == 1);

        // Set the mocktime to beyond the download timeout and the node should disconnect.
        nNewMocktime += ((rman.BlockDownloadTimeout() + 1000000) / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;
        rman.DisconnectOnDownloadTimeout(&dummyNodeGraphene, consensusParams, nNow);
        // After checking the node for a disconnect the subblock should have been removed from the
        // list since it was over the limit, even though a disconnect was not issued.
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeGraphene.GetId()].vBlocksInFlight.size() == 0);
        BOOST_CHECK(!dummyNodeGraphene.IsDisconnecting()); // node should NOT be disconnected


        // Check disconnect timeout (with graphene block enabled) for a subblock to make sure
        // all the data structures get cleaned up for thinblocks.
        //
        // make a new BLOCK request which follows the last subblock request. We should now have
        // two items in the queued request list with the subblock coming first and the block second.
        resetnode.ResetDisconnect(dummyNodeGraphene);
        rman_access.ClearNodeState(dummyNodeGraphene.GetId());
        rman.MapBlocksInFlightClear();

        rman.AskFor(inv_block, &dummyNodeGraphene, objType::SUBBLOCK);
        BOOST_CHECK(rman.RequestBlock(&dummyNodeGraphene, inv_block, objType::SUBBLOCK) == true);
        BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeGraphene.GetId()].vBlocksInFlight.size() == 1);

        // thinblock is in flight
        BOOST_CHECK(thinrelay.IsBlockInFlight(&dummyNodeGraphene, NetMsgType::GRAPHENEBLOCK, inv_block.hash));
        thinrelay.SetBlockToReconstruct(&dummyNodeGraphene, inv_block.hash);
        BOOST_CHECK(thinrelay.BlockToReconstructExists(dummyNodeGraphene.GetId(), inv_block.hash));

        uint256 hash_block2 = GetRandHash();
        CInv inv_block2(MSG_BLOCK, hash_block2);
        nNewMocktime += 10;
        SetMockTime(nNewMocktime);
        rman.AskFor(inv_block2, &dummyNodeGraphene, objType::BLOCK);
        BOOST_CHECK(rman.RequestBlock(&dummyNodeGraphene, inv_block2, objType::BLOCK) == true);
        BOOST_CHECK(NetMessage(dummyNodeGraphene.vSendMsg) == "get_grblk");

        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeGraphene.GetId()].vBlocksInFlight.size() == 2);


        // Set the mocktime to beyond the download timeout and the node should NOT disconnect because
        // the first block in the list is a subblock. This subblock however, should now have been removed
        // from the list so that the next time we check we'll get the BLOCK at the top of the list.
        nNewMocktime += ((rman.BlockDownloadTimeout() + (1000000 * 11)) / 1000000);
        SetMockTime(nNewMocktime);
        nNow = nNewMocktime * 1000000;
        rman.DisconnectOnDownloadTimeout(&dummyNodeGraphene, consensusParams, nNow);
        // After checking the node for a disconnect the subblock should have been removed from the
        // list since it was over the limit, even though a disconnect was not issued.
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeGraphene.GetId()].vBlocksInFlight.size() == 1);
        BOOST_CHECK(!dummyNodeGraphene.IsDisconnecting()); // node should NOT be disconnected

        // thinblock not in flight
        BOOST_CHECK(!thinrelay.IsBlockInFlight(&dummyNodeGraphene, NetMsgType::GRAPHENEBLOCK, inv_block.hash));
        BOOST_CHECK(!thinrelay.BlockToReconstructExists(dummyNodeGraphene.GetId(), inv_block.hash));

        // Run the disconnect logic the second time and we should trigger the disconnect
        rman.DisconnectOnDownloadTimeout(&dummyNodeGraphene, consensusParams, nNow);
        RmanNodeState = rman_access.GetNodeState();
        BOOST_CHECK(RmanNodeState[dummyNodeGraphene.GetId()].vBlocksInFlight.size() == 1);
        BOOST_CHECK(dummyNodeGraphene.IsDisconnecting()); // node should NOT be disconnected
    }

    // Final cleanup: Unset mocktime
    SetMockTime(0);
    requester.MapBlocksInFlightClear();
    CleanupAll(vNodes);

    // remove from vNodes
    vNodes.erase(remove(vNodes.begin(), vNodes.end(), &dummyNodeGraphene), vNodes.end());
    vNodes.erase(remove(vNodes.begin(), vNodes.end(), &dummyNodeNone), vNodes.end());
    vNodes.erase(remove(vNodes.begin(), vNodes.end(), &dummyNodeCmpct), vNodes.end());
    vNodes.erase(remove(vNodes.begin(), vNodes.end(), &dummyNodeXthin), vNodes.end());
    for (CNode *node : {&dummyNodeXthin, &dummyNodeGraphene, &dummyNodeCmpct, &dummyNodeNone})
        ClearPrioritySendReferences(*node);
}

BOOST_AUTO_TEST_CASE(askfor_tests)
{
    CAddress addr1(ipaddress(0xa0b0c001, 10000));
    CAddress addr2(ipaddress(0xa0b0c002, 10001));
    CAddress addr3(ipaddress(0xa0b0c003, 10002));
    CAddress addr4(ipaddress(0xa0b0c004, 10003));
    CAddress addr5(ipaddress(0xa0b0c005, 10004));
    CAddress addr6(ipaddress(0xa0b0c006, 10005));
    CAddress addr7(ipaddress(0xa0b0c007, 10006));
    CAddress addr8(ipaddress(0xa0b0c008, 10007));

    // create nodes
    CNode *dummyNode1 = new CNode(INVALID_SOCKET, addr1, "", true);
    CNode *dummyNode2 = new CNode(INVALID_SOCKET, addr2, "", true);
    CNode *dummyNode3 = new CNode(INVALID_SOCKET, addr3, "", true);
    CNode *dummyNode4 = new CNode(INVALID_SOCKET, addr4, "", true);
    CNode *dummyNode5 = new CNode(INVALID_SOCKET, addr5, "", true);
    CNode *dummyNode6 = new CNode(INVALID_SOCKET, addr6, "", true);
    CNode *dummyNode7 = new CNode(INVALID_SOCKET, addr7, "", true);
    CNode *dummyNode8 = new CNode(INVALID_SOCKET, addr8, "", true);

    CRequestManager rman;
    CRequestManagerTest rman_access(&rman);
    std::map<uint256, CUnknownObj> mapTxnToAdd;
    std::map<uint256, CUnknownObj> mapTxnInfo;
    std::map<uint256, CUnknownObj> mapBlkToAdd;
    std::map<uint256, CUnknownObj> mapBlkInfo;
    std::map<uint256, CUnknownObj> mapTmp;
    std::set<uint256> setDeleter;
    std::set<uint256> setBlockDeleter;

    /*** tests for transactions ***/
    uint256 hash_txn = GetRandHash();
    CInv inv_txn(MSG_TX, hash_txn);

    // make a new transaction request2. There should be one item in mapTxnToAdd and 3 sources
    rman.AskFor(inv_txn, dummyNode1, objType::TXN);
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    setDeleter = rman_access.GetSetDeleter();
    mapTxnInfo = rman_access.GetMapTxnInfo();
    BOOST_CHECK_EQUAL(mapTxnToAdd[inv_txn.hash].availableFrom.size(), 1);
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setDeleter.count(inv_txn.hash), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 0);

    rman.AskFor(inv_txn, dummyNode2, objType::TXN);
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    setDeleter = rman_access.GetSetDeleter();
    mapTxnInfo = rman_access.GetMapTxnInfo();
    BOOST_CHECK_EQUAL(mapTxnToAdd[inv_txn.hash].availableFrom.size(), 2);
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setDeleter.count(inv_txn.hash), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 0);

    rman.AskFor(inv_txn, dummyNode3, objType::TXN);
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    setDeleter = rman_access.GetSetDeleter();
    mapTxnInfo = rman_access.GetMapTxnInfo();
    BOOST_CHECK_EQUAL(mapTxnToAdd[inv_txn.hash].availableFrom.size(), 3);
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setDeleter.count(inv_txn.hash), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 0);

    rman.AskFor(inv_txn, dummyNode4, objType::TXN);
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    mapTxnInfo = rman_access.GetMapTxnInfo();
    setDeleter = rman_access.GetSetDeleter();
    BOOST_CHECK_EQUAL(mapTxnToAdd[inv_txn.hash].availableFrom.size(), 3); // not added because only 3 maximum allowed
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setDeleter.count(inv_txn.hash), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 0);

    // add the new requests. mapTxnToAdd elements should be moved to mapTxnInfo.
    mapTmp.clear();
    rman.GetTxnRequests(mapTmp);
    rman.AddNewTxnRequests(mapTmp);
    mapTxnInfo = rman_access.GetMapTxnInfo();
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 1);


    // Mark a txn as received. The deleter should then have one item added to it.
    rman.Accepted(inv_txn, dummyNode1);
    setDeleter = rman_access.GetSetDeleter();
    BOOST_CHECK_EQUAL(setDeleter.count(inv_txn.hash), 1);
    BOOST_CHECK_EQUAL(setDeleter.size(), 1);

    // map still retains it's entry until the deleter gets called.
    BOOST_CHECK_EQUAL(mapTxnInfo[inv_txn.hash].availableFrom.size(), 3);
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 0);

    // Add another new request so that both mapTxnInfo and mapTxnToAdd have entries
    uint256 hash_txn2 = GetRandHash();
    CInv inv_txn2(MSG_TX, hash_txn2);
    rman.AskFor(inv_txn2, dummyNode3, objType::TXN);
    mapTxnInfo = rman_access.GetMapTxnInfo();
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 1);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 1);

    // Receive the new txn before it gets added to mapTxnInfo
    mapTmp.clear();
    rman.GetTxnRequests(mapTmp);
    rman.Accepted(inv_txn2, dummyNode1);
    setDeleter = rman_access.GetSetDeleter();
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    BOOST_CHECK_EQUAL(setDeleter.count(inv_txn2.hash), 1);
    BOOST_CHECK_EQUAL(setDeleter.size(), 2);

    // now run the deleter and all maps should be empty
    rman.RunTxnDeleter(mapTmp);
    setDeleter = rman_access.GetSetDeleter();
    mapTxnInfo = rman_access.GetMapTxnInfo();
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    BOOST_CHECK_EQUAL(setDeleter.size(), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 0);
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 0);


    // Make a new request and push it to mapTxnInfo
    uint256 hash_txn3 = GetRandHash();
    CInv inv_txn3(MSG_TX, hash_txn3);
    rman.AskFor(inv_txn3, dummyNode1, objType::TXN);
    mapTmp.clear();
    rman.GetTxnRequests(mapTmp);
    rman.CheckIfNewSource(mapTmp, mapTxnInfo);
    rman.AddNewTxnRequests(mapTmp);
    mapTxnInfo = rman_access.GetMapTxnInfo();
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 1);
    BOOST_CHECK_EQUAL(mapTxnInfo[inv_txn3.hash].availableFrom.size(), 1);

    rman.AskFor(inv_txn3, dummyNode2, objType::TXN);
    mapTmp.clear();
    rman.GetTxnRequests(mapTmp);
    mapTxnInfo = rman_access.GetMapTxnInfo();
    rman.CheckIfNewSource(mapTmp, mapTxnInfo);
    rman.AddNewTxnRequests(mapTmp);
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 1);
    BOOST_CHECK_EQUAL(mapTxnInfo[inv_txn3.hash].availableFrom.size(), 2);

    rman.AskFor(inv_txn3, dummyNode3, objType::TXN);
    mapTmp.clear();
    rman.GetTxnRequests(mapTmp);
    rman.CheckIfNewSource(mapTmp, mapTxnInfo);
    rman.AddNewTxnRequests(mapTmp);
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 1);
    BOOST_CHECK_EQUAL(mapTxnInfo[inv_txn3.hash].availableFrom.size(), 3);

    rman.AskFor(inv_txn3, dummyNode4, objType::TXN);
    mapTmp.clear();
    rman.GetTxnRequests(mapTmp);
    rman.CheckIfNewSource(mapTmp, mapTxnInfo);
    rman.AddNewTxnRequests(mapTmp);
    mapTxnToAdd = rman_access.GetMapTxnToAdd();
    BOOST_CHECK_EQUAL(mapTxnToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapTxnInfo.size(), 1);
    BOOST_CHECK_EQUAL(mapTxnInfo[inv_txn3.hash].availableFrom.size(), 3); // no source added

    /*** tests for blocks ***/
    uint256 hash_block = GetRandHash();
    CInv inv_block(MSG_BLOCK, hash_block);

    // make a new transaction request. There should be one item in mapTxnToAdd.
    rman.AskFor(inv_block, dummyNode1, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd[inv_block.hash].availableFrom.size(), 1);
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);

    // deleter should have one item added to it
    rman.Accepted(inv_block, dummyNode1);
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.size(), 1);

    // map still retains it's entry until the deleter gets called.
    BOOST_CHECK_EQUAL(mapBlkToAdd[inv_block.hash].availableFrom.size(), 1);
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 1);
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 0);

    // add the new requests. mapBlkToAdd elements should be moved to mapBlkInfo.
    mapTmp.clear();
    rman.GetBlockRequests(mapTmp);
    rman.AddNewBlockRequests(mapTmp);
    mapBlkInfo = rman_access.GetMapBlkInfo();
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 1);

    // now run the deleter and all maps should be empty
    rman.RunBlockDeleter(mapBlkToAdd);
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    mapBlkInfo = rman_access.GetMapBlkInfo();
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    BOOST_CHECK_EQUAL(setBlockDeleter.size(), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 0);

    /** Test multiple requests for same block from different peers */
    rman.AskFor(inv_block, dummyNode1, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd[inv_block.hash].availableFrom.size(), 1);
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 0);

    // blocks are handled differently than transactions. A new source should have been added.
    rman.ProcessingBlock(inv_block.hash, dummyNode1);
    rman.AskFor(inv_block, dummyNode2, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkToAdd[inv_block.hash].availableFrom.size(), 2); // there should be another source
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 0);

    // Add multiple new sources.  For blocks it should be possible, for transactions there is a limit of 3
    rman.AskFor(inv_block, dummyNode3, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkToAdd[inv_block.hash].availableFrom.size(), 3); // there should be another source
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 0);

    rman.AskFor(inv_block, dummyNode4, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkToAdd[inv_block.hash].availableFrom.size(), 4); // there should be another source
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 0);

    rman.AskFor(inv_block, dummyNode5, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkToAdd[inv_block.hash].availableFrom.size(), 5); // there should be another source
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 0);

    // Try to add the same source again.  Nothing should be added.
    rman.AskFor(inv_block, dummyNode5, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkToAdd[inv_block.hash].availableFrom.size(), 5); // no new source
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 0);

    // Add the new requests to mapBlkInfo, the re-request map, and then try to add more sources. With blocks
    // it should be possible to continue to add more sources.
    mapTmp.clear();
    rman.GetBlockRequests(mapTmp);
    rman.AddNewBlockRequests(mapTmp);
    mapBlkInfo = rman_access.GetMapBlkInfo();
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 1);

    // add more sources. This time however the sources should increase
    // but there will be no new requests in mapBlkToAdd and mapBlkInfo should remain
    // unchanged with 1 re-request item still remaining.
    rman.AskFor(inv_block, dummyNode6, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    mapBlkInfo = rman_access.GetMapBlkInfo();
    rman.CheckIfNewSource(mapBlkToAdd, mapBlkInfo);
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo[inv_block.hash].availableFrom.size(), 6); // there should be another source

    rman.AskFor(inv_block, dummyNode7, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    mapBlkInfo = rman_access.GetMapBlkInfo();
    rman.CheckIfNewSource(mapBlkToAdd, mapBlkInfo);
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo[inv_block.hash].availableFrom.size(), 7); // there should be another source

    rman.AskFor(inv_block, dummyNode8, objType::BLOCK);
    mapBlkToAdd = rman_access.GetMapBlkToAdd();
    mapBlkInfo = rman_access.GetMapBlkInfo();
    rman.CheckIfNewSource(mapBlkToAdd, mapBlkInfo);
    setBlockDeleter = rman_access.GetSetBlockDeleter();
    BOOST_CHECK_EQUAL(mapBlkToAdd.size(), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo.size(), 1);
    BOOST_CHECK_EQUAL(setBlockDeleter.count(inv_block.hash), 0);
    BOOST_CHECK_EQUAL(mapBlkInfo[inv_block.hash].availableFrom.size(), 8); // there should be another source
}

BOOST_AUTO_TEST_CASE(reject_does_not_pin_txn_requests)
{
    // Not freed: the request manager keeps references to them
    CNode *nodeA = new CNode(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c001, 10000)), "", true);
    CNode *nodeB = new CNode(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c002, 10000)), "", true);
    CRequestManager rman;
    CRequestManagerTest rman_access(&rman);
    IsChainNearlySyncdSet(true);
    const unsigned int nRetryInterval = txRetryInterval.Value();
    txRetryInterval.Set(1000); // 1 ms

    // Announced by A and requested from A
    CInv inv(MSG_TX, GetRandHash());
    rman.AskFor(inv, nodeA, objType::TXN);
    rman.SendRequests();
    BOOST_REQUIRE(rman_access.GetMapTxnInfo().count(inv.hash));

    BOOST_CHECK_EQUAL(rman_access.GetMapTxnInfo()[inv.hash].outstandingReqs, 1);

    // A reject from B, which was never asked, is ignored
    rman.Rejected(inv, nodeB, REJECT_INSUFFICIENTFEE);
    BOOST_CHECK_EQUAL(rman_access.GetMapTxnInfo()[inv.hash].outstandingReqs, 1);

    // A reject from A is counted, and the request is then retried and, with no sources left, dropped
    rman.Rejected(inv, nodeA, REJECT_INSUFFICIENTFEE);
    BOOST_CHECK_EQUAL(rman_access.GetMapTxnInfo()[inv.hash].outstandingReqs, 0);
    MilliSleep(50);
    rman_access.SendTxnReRequests();
    BOOST_CHECK_EQUAL(rman_access.GetSetDeleter().count(inv.hash), 1);

    txRetryInterval.Set(nRetryInterval);
    IsChainNearlySyncdSet(false);
}

BOOST_AUTO_TEST_CASE(block_failing_checkblock_is_requested_again)
{
    CAddress addr(ipaddress(0xa0b0c001, 10000));
    CNode node(INVALID_SOCKET, addr, "", true);
    CRequestManagerTest rman_access(&requester);

    // Same header as the genesis block, different body
    CBlock block(Params().GenesisBlock());
    CMutableTransaction coinbase(*block.vtx[0]);
    coinbase.vout[0].nValue += 1;
    block.vtx[0] = MakeTransactionRef(coinbase);
    ConstCBlockRef pblock = std::make_shared<const CBlock>(block);
    CInv inv(MSG_BLOCK, pblock->GetHash());

    requester.AskFor(inv, &node, objType::BLOCK);
    std::map<uint256, CUnknownObj> mapTmp;
    requester.GetBlockRequests(mapTmp);
    requester.AddNewBlockRequests(mapTmp);
    requester.ProcessingBlock(inv.hash, &node);
    BOOST_CHECK(rman_access.GetMapBlkInfo()[inv.hash].fProcessing);

    CValidationState state;
    BOOST_CHECK(!ProcessSummaryBlock(state, Params(), &node, pblock, false, nullptr, SINGLE_THREADED));
    BOOST_CHECK(!state.IsInvalid());
    BOOST_CHECK(!rman_access.GetMapBlkInfo()[inv.hash].fProcessing);

    rman_access.Cleanup(inv);
    // Don't leave references to this stack node in the global requester.
    requester.RunBlockDeleter(mapTmp);
    thinrelay.ClearAllBlocksInFlight(node.GetId());
    ClearPrioritySendReferences(node);
}

// A summary listing numProofs sub-block proofs. With fValidPow the proofs and the summary carry the
// work they claim, otherwise the proofs are ground to fail it. nDeclaredSubblocks overrides the count
// written in the miner data; chain work follows that declared count.
static CBlockRef MakeRequestTestSummary(const CBlockIndex *parent,
    size_t numProofs,
    bool fValidPow,
    uint8_t numUncles = 0,
    int nDeclaredSubblocks = -1)
{
    const Consensus::Params &params = Params().GetConsensus();
    const uint256 prevHash = parent->GetBlockHash();
    const uint256 uncleParent = numUncles ? parent->pprev->GetBlockHash() : uint256();
    const uint32_t nBitsUncle = numUncles ? parent->pprev->tgtBits() : 0;
    const uint8_t nSubblocks = nDeclaredSubblocks < 0 ? uint8_t(numProofs - numUncles) : uint8_t(nDeclaredSubblocks);
    CBlockRef block = MakeBlockRef();
    block->hashPrevBlock = prevHash;
    block->height = parent->height() + 1;
    block->hashAncestor = parent->GetChildsConsensusAncestor()->GetBlockHash();
    block->nTime = GetTime();
    const uint32_t nBits = GetNextWorkRequired(parent, block.get(), params);
    block->nBits = nBits;
    block->chainWork = ArithToUint256(parent->chainWork() + GetWorkForDifficultyBits(nBits) +
                                      arith_uint256(numUncles) * GetWorkForDifficultyBits(nBitsUncle) +
                                      arith_uint256(nSubblocks) * GetWorkForDifficultyBits(nBits));
    std::vector<std::pair<uint256, std::vector<uint8_t> > > proofs;
    for (size_t i = 0; i < numProofs; i++)
    {
        uint256 mhc = GetRandHash();
        std::vector<uint8_t> nonce(4, 0);
        const uint256 &proofParent = i < numUncles ? uncleParent : prevHash;
        const uint32_t proofBits = i < numUncles ? nBitsUncle : nBits;
        for (uint32_t n = 0; CheckProofOfWork(GetMiningHash(mhc, nonce), proofParent, proofBits, params) != fValidPow;
             n++)
            memcpy(nonce.data(), &n, sizeof(n));
        proofs.emplace_back(mhc, nonce);
    }
    CDataStream ds(SER_NETWORK, PROTOCOL_VERSION);
    ds << uint8_t(DEFAULT_MINER_DATA_SUMMARYBLOCK_VERSION) << uncleParent << numUncles << nBitsUncle << nSubblocks
       << nBits << proofs;

    block->minerData.assign(ds.begin(), ds.end());
    block->nonce.resize(4, 0);
    block->UpdateHeader();
    for (uint32_t n = 0; fValidPow && !CheckProofOfWork(block->GetMiningHash(), prevHash, nBits, params); n++)
        memcpy(block->nonce.data(), &n, sizeof(n));
    return block;
}

// How many of the summary's listed sub-blocks are queued for request
static size_t RequestedSubblocks(CRequestManagerTest &rman, const CBlockRef &summary)
{
    std::map<uint256, CUnknownObj> mapBlkToAdd = rman.GetMapBlkToAdd();
    size_t count = 0;
    for (const auto &proof : ParseSummaryBlockMinerData(summary->minerData).vSubblockProofs)
        count += mapBlkToAdd.count(proof.first);
    return count;
}

// Regtest, so the test can grind proofs of work
struct RegtestRequestSetup : public TestingSetup
{
    CNode node;
    const uint64_t forkTime;
    const bool nearlySynced;

    RegtestRequestSetup()
        : TestingSetup(CBaseChainParams::REGTEST),
          node(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c001, 10000)), "", true), forkTime(nMiningForkTime),
          nearlySynced(IsChainNearlySyncd())
    {
        SetConnected(node);
        IsChainNearlySyncdSet(true);
    }

    ~RegtestRequestSetup()
    {
        CRequestManagerTest(&requester).ClearMapBlkToAdd();
        BOOST_CHECK_EQUAL(node.GetRefCount(), 0);
        nMiningForkTime = forkTime;
        IsChainNearlySyncdSet(nearlySynced);
    }
};

BOOST_FIXTURE_TEST_CASE(summary_subblock_requests_need_valid_header, RegtestRequestSetup)
{
    CRequestManagerTest rman(&requester);
    const size_t nProofs = Params().GetConsensus().tailstorm_k - 1;
    const CBlockIndex *parent = chainActive.Tip();
    CBlockRef good = MakeRequestTestSummary(parent, nProofs, true);

    // Before the fork no sub-blocks exist, so nothing is requested
    nMiningForkTime = chainActive.Tip()->GetMedianTimePast() + 1;
    BOOST_REQUIRE(!IsUpgrade2Pending(chainActive.Tip()) && !IsUpgrade2Activated(chainActive.Tip()));
    BlockReceivedPostProcessing(&node, good);
    BOOST_CHECK_EQUAL(RequestedSubblocks(rman, good), 0);

    // Once the fork is pending, a summary with too many proofs or proofs without work is ignored
    nMiningForkTime = chainActive.Tip()->GetMedianTimePast();
    BOOST_REQUIRE(IsUpgrade2Pending(chainActive.Tip()));
    CBlockRef tooMany = MakeRequestTestSummary(parent, 1000, false);
    BlockReceivedPostProcessing(&node, tooMany);
    BOOST_CHECK_EQUAL(RequestedSubblocks(rman, tooMany), 0);
    CBlockRef noWork = MakeRequestTestSummary(parent, nProofs, false);
    BlockReceivedPostProcessing(&node, noWork);
    BOOST_CHECK_EQUAL(RequestedSubblocks(rman, noWork), 0);

    // Invalid proof counts must not populate the request tables.
    {
        CBlockRef oversized = MakeRequestTestSummary(parent, 255, true);
        CValidationState state;
        BOOST_REQUIRE(!CheckBlockHeader(Params().GetConsensus(), *oversized, state, true));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-wrong-number-of-subblocks");
        BlockReceivedPostProcessing(&node, oversized);
        BOOST_CHECK_EQUAL(RequestedSubblocks(rman, oversized), 0);

        CBlockRef undeclared = MakeRequestTestSummary(parent, nProofs, true, 0, 0);
        state = CValidationState();
        BOOST_REQUIRE(!CheckBlockHeader(Params().GetConsensus(), *undeclared, state, true));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-wrong-number-of-subblocks");
        BlockReceivedPostProcessing(&node, undeclared);
        BOOST_CHECK_EQUAL(RequestedSubblocks(rman, undeclared), 0);
    }

    // and a summary whose header checks out gets its sub-blocks requested
    BlockReceivedPostProcessing(&node, good);
    BOOST_CHECK_EQUAL(RequestedSubblocks(rman, good), nProofs);
}

BOOST_FIXTURE_TEST_CASE(summary_subblock_requests_need_parent_context, RegtestRequestSetup)
{
    CRequestManagerTest rman(&requester);
    CBlockIndex *genesis = chainActive.Tip();
    nMiningForkTime = genesis->GetMedianTimePast();

    CBlockHeader parentHeader = genesis->GetBlockHeader();
    parentHeader.hashPrevBlock = genesis->GetBlockHash();
    parentHeader.height = genesis->height() + 1;
    parentHeader.hashAncestor = genesis->GetChildsConsensusAncestor()->GetBlockHash();
    parentHeader.nTime = genesis->GetBlockTime() + 1;
    parentHeader.chainWork = ArithToUint256(genesis->chainWork() + GetWorkForDifficultyBits(parentHeader.nBits));
    parentHeader.nonce.resize(4);
    for (uint32_t n = 0;
         !CheckProofOfWork(parentHeader.GetMiningHash(), uint256(), parentHeader.nBits, Params().GetConsensus()); n++)
        memcpy(parentHeader.nonce.data(), &n, sizeof(n));
    CValidationState parentState;
    BOOST_REQUIRE(CheckBlockHeader(Params().GetConsensus(), parentHeader, parentState, true));
    BOOST_REQUIRE(ContextualCheckBlockHeader(Params(), parentHeader, parentState, genesis));

    const uint256 parentHash = parentHeader.GetHash();
    CBlockIndex unknownParent(parentHeader);
    unknownParent.phashBlock = &parentHash;
    unknownParent.pprev = genesis;
    BOOST_REQUIRE(LookupBlockIndex(parentHash) == nullptr);
    const size_t nProofs = Params().GetConsensus().tailstorm_k - 1;
    for (size_t count : {nProofs, size_t(510)})
    {
        // The 255+255 proof list is invalid even before parent lookup.
        CBlockRef unknown = MakeRequestTestSummary(&unknownParent, count, true, count == 510 ? 255 : 0);
        CValidationState state;
        BOOST_REQUIRE_EQUAL(CheckBlockHeader(Params().GetConsensus(), *unknown, state, true), count == nProofs);
        BlockReceivedPostProcessing(&node, unknown);
        BOOST_CHECK_EQUAL(RequestedSubblocks(rman, unknown), 0);
    }

    CBlockIndex *parent = nullptr;
    {
        LOCK(cs_main);
        parent = AddToBlockIndex(Params(), parentHeader);
    }
    BOOST_REQUIRE(parent != nullptr);
    nMiningForkTime = parent->GetMedianTimePast();
    BOOST_REQUIRE(!IsUpgrade2Pending(genesis) && !IsUpgrade2Activated(genesis));
    BOOST_REQUIRE(IsUpgrade2Pending(parent));
    BOOST_REQUIRE(chainActive.Tip() == genesis);
    CBlockRef good = MakeRequestTestSummary(parent, nProofs, true);
    CValidationState state;
    BOOST_REQUIRE(ContextualCheckBlockHeader(Params(), *good, state, parent));

    // A valid competing parent supplies fork context while the active tip is still pre-fork.
    BlockReceivedPostProcessing(&node, good);
    BOOST_CHECK_EQUAL(RequestedSubblocks(rman, good), nProofs);
    rman.ClearMapBlkToAdd();

    // Regtest inherits the parent target; require more work than this summary declares.
    nMiningForkTime = genesis->GetMedianTimePast();
    const uint32_t parentBits = parent->tgtBits();
    arith_uint256 harderTarget = UintToArith256(Params().GetConsensus().powLimit);
    harderTarget >>= 4;
    parent->SetBlockHeaderBits(harderTarget.GetCompact());
    state = CValidationState();
    BOOST_CHECK(!ContextualCheckBlockHeader(Params(), *good, state, parent));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-diffbits");
    BlockReceivedPostProcessing(&node, good);
    BOOST_CHECK_EQUAL(RequestedSubblocks(rman, good), 0);
    parent->SetBlockHeaderBits(parentBits);
}

BOOST_AUTO_TEST_CASE(askfor_one_peer_cannot_fill_txn_requests)
{
    // Declared before rman so they outlive the references it holds.
    CNode attacker(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c001, 10000)), "", true);
    CNode honest(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c002, 10001)), "", true);

    CRequestManager rman;
    CRequestManagerTest rman_access(&rman);
    rman.UpdateTxnRequestLimits(2);

    // One peer announces more unknown transactions than the global cap, and they become in-flight requests.
    for (uint64_t i = 0; i <= MAX_IN_FLIGHT_REQS; i++)
        rman.AskFor(CInv(MSG_TX, GetRandHash()), &attacker, objType::TXN);
    std::map<uint256, CUnknownObj> mapTmp;
    rman.GetTxnRequests(mapTmp);
    rman.AddNewTxnRequests(mapTmp);

    // Another peer's announcement must still be requested.
    CInv inv(MSG_TX, GetRandHash());
    rman.AskFor(inv, &honest, objType::TXN);
    BOOST_CHECK_EQUAL(rman_access.GetMapTxnToAdd().count(inv.hash), 1);

    // The attacker filled only its share, and gets it back once its requests are erased.
    BOOST_CHECK_EQUAL(attacker.nTxnRequests.load(), MAX_IN_FLIGHT_REQS / 2);
    rman_access.CleanupTxnRequests();
    BOOST_CHECK_EQUAL(attacker.nTxnRequests.load(), 0);
    BOOST_CHECK_EQUAL(honest.nTxnRequests.load(), 0);
    BOOST_CHECK_EQUAL(rman_access.GetTxnRequestCount(), 0);
}

BOOST_AUTO_TEST_CASE(askfor_peer_share_adapts_when_peers_join)
{
    CNode first(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c001, 10000)), "", true);
    CNode second(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c002, 10001)), "", true);
    CNode third(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c003, 10002)), "", true);
    CNode fourth(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c004, 10003)), "", true);
    CRequestManager rman;
    CRequestManagerTest access(&rman);
    rman.UpdateTxnRequestLimits(1);

    // Keep requests in both maps so a joining peer must reclaim both queued and in-flight capacity.
    for (uint64_t i = 0; i < MAX_IN_FLIGHT_REQS * 3 / 4; i++)
        rman.AskFor(CInv(MSG_TX, GetRandHash()), &first, objType::TXN);
    std::map<uint256, CUnknownObj> pending;
    rman.GetTxnRequests(pending);
    rman.AddNewTxnRequests(pending);
    for (uint64_t i = MAX_IN_FLIGHT_REQS * 3 / 4; i <= MAX_IN_FLIGHT_REQS; i++)
        rman.AskFor(CInv(MSG_TX, GetRandHash()), &first, objType::TXN);
    BOOST_REQUIRE_EQUAL(first.nTxnRequests.load(), MAX_IN_FLIGHT_REQS);
    BOOST_CHECK_EQUAL(access.GetTxnRequestCount(), MAX_IN_FLIGHT_REQS);

    std::vector<CNode *> peers = {&first, &second, &third, &fourth};
    for (size_t count = 2; count <= peers.size(); count++)
    {
        rman.UpdateTxnRequestLimits(count);
        const uint64_t limit = MAX_IN_FLIGHT_REQS / count;
        for (size_t i = 0; i < count - 1; i++)
            BOOST_CHECK_EQUAL(peers[i]->nTxnRequests.load(), limit);

        // The new peer can immediately use its share even though the first peer filled the entire map.
        for (uint64_t i = 0; i <= limit; i++)
            rman.AskFor(CInv(MSG_TX, GetRandHash()), peers[count - 1], objType::TXN);
        BOOST_CHECK_EQUAL(peers[count - 1]->nTxnRequests.load(), limit);
        BOOST_CHECK_EQUAL(access.GetTxnRequestCount(), count * limit);
    }
    rman.UpdateTxnRequestLimits(5);
    for (CNode *peer : peers)
        BOOST_CHECK_EQUAL(peer->nTxnRequests.load(), MAX_IN_FLIGHT_REQS / 4);

    access.CleanupTxnRequests();
    for (CNode *peer : peers)
        BOOST_CHECK_EQUAL(peer->nTxnRequests.load(), 0);
    BOOST_CHECK_EQUAL(access.GetTxnRequestCount(), 0);
}

BOOST_AUTO_TEST_CASE(askfor_new_peer_reclaims_disconnected_requests)
{
    CNode first(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c001, 10000)), "", true);
    CNode replacement(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c002, 10001)), "", true);
    CRequestManager rman;
    CRequestManagerTest access(&rman);
    rman.InitializeNodeState(first.GetId());
    rman.InitializeNodeState(replacement.GetId());
    rman.UpdateTxnRequestLimits(1, &first);
    for (uint64_t i = 0; i < MAX_IN_FLIGHT_REQS; i++)
        rman.AskFor(CInv(MSG_TX, GetRandHash()), &first, objType::TXN);
    BOOST_REQUIRE_EQUAL(first.nTxnRequests.load(), MAX_IN_FLIGHT_REQS);

    first.CloseSocketDisconnect("test replaces the only peer");
    rman.UpdateTxnRequestLimits(1, &replacement);
    BOOST_CHECK_EQUAL(first.nTxnRequests.load(), 0);
    const CInv inv(MSG_TX, GetRandHash());
    rman.AskFor(inv, &replacement, objType::TXN);
    BOOST_CHECK_EQUAL(access.GetMapTxnToAdd().count(inv.hash), 1);
    access.CleanupTxnRequests();
    BOOST_CHECK_EQUAL(access.GetTxnRequestCount(), 0);
}

BOOST_AUTO_TEST_CASE(askfor_peer_share_scales_with_throughput)
{
    CNode first(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c001, 10000)), "", true);
    CNode second(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c002, 10001)), "", true);
    CRequestManager rman;
    CRequestManagerTest access(&rman);
    access.SetTxnRate(20000);
    rman.UpdateTxnRequestLimits(2);

    for (uint64_t i = 0; i <= MAX_IN_FLIGHT_REQS; i++)
        rman.AskFor(CInv(MSG_TX, GetRandHash()), &first, objType::TXN);
    BOOST_CHECK_EQUAL(first.nTxnRequests.load(), MAX_IN_FLIGHT_REQS);
    const CInv inv(MSG_TX, GetRandHash());
    rman.AskFor(inv, &second, objType::TXN);
    BOOST_CHECK_EQUAL(access.GetMapTxnToAdd().count(inv.hash), 1);
    access.CleanupTxnRequests();
    BOOST_CHECK_EQUAL(access.GetTxnRequestCount(), 0);
}

BOOST_AUTO_TEST_CASE(askfor_light_clients_do_not_shrink_full_peer_share)
{
    CNode full(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c001, 10000)), "", true);
    CNode client1(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c002, 10001)), "", true);
    CNode client2(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c003, 10002)), "", true);
    CNode client3(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c004, 10003)), "", true);
    const std::vector<CNode *> peers = {&full, &client1, &client2, &client3};
    for (CNode *peer : peers)
    {
        peer->fSuccessfullyConnected = true;
        peer->fClient = (peer != &full);
    }
    {
        LOCK(cs_vNodes);
        vNodes.insert(vNodes.end(), peers.begin(), peers.end());
    }

    // Light clients do not relay transactions, so the only full node keeps the whole limit.
    const size_t nPeers = CountTxnRequestPeers(&full);
    BOOST_CHECK_EQUAL(nPeers, 1);
    CRequestManager rman;
    CRequestManagerTest access(&rman);
    rman.UpdateTxnRequestLimits(nPeers, &full);
    for (uint64_t i = 0; i <= MAX_IN_FLIGHT_REQS; i++)
        rman.AskFor(CInv(MSG_TX, GetRandHash()), &full, objType::TXN);
    BOOST_CHECK_EQUAL(full.nTxnRequests.load(), MAX_IN_FLIGHT_REQS);

    access.CleanupTxnRequests();
    BOOST_CHECK_EQUAL(access.GetTxnRequestCount(), 0);
    LOCK(cs_vNodes);
    for (CNode *peer : peers)
        vNodes.erase(std::remove(vNodes.begin(), vNodes.end(), peer), vNodes.end());
}

BOOST_AUTO_TEST_CASE(askfor_light_client_gets_baseline_share)
{
    CNode full(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c001, 10000)), "", true);
    CNode client(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c002, 10001)), "", true);
    client.fClient = true;
    CRequestManager rman;
    CRequestManagerTest access(&rman);
    const uint64_t baseline = MAX_IN_FLIGHT_REQS * DEFAULT_TX_REQUEST_PEER_SHARE / 100;

    // A peer claims to be a client in its VERSION, so a client never gets more than the baseline share,
    // even next to a single full node, and the full node can use the rest.
    rman.UpdateTxnRequestLimits(1, &client);
    for (uint64_t i = 0; i <= MAX_IN_FLIGHT_REQS; i++)
        rman.AskFor(CInv(MSG_TX, GetRandHash()), &client, objType::TXN);
    BOOST_CHECK_EQUAL(client.nTxnRequests.load(), baseline);

    rman.UpdateTxnRequestLimits(1, &full);
    for (uint64_t i = 0; i <= MAX_IN_FLIGHT_REQS; i++)
        rman.AskFor(CInv(MSG_TX, GetRandHash()), &full, objType::TXN);
    BOOST_CHECK_EQUAL(full.nTxnRequests.load(), MAX_IN_FLIGHT_REQS - baseline);
    BOOST_CHECK_EQUAL(client.nTxnRequests.load(), baseline);

    access.CleanupTxnRequests();
    BOOST_CHECK_EQUAL(access.GetTxnRequestCount(), 0);
}

// A subblock built on the summary, naming the given parent subblocks, mined at the target.
static CBlockRef MakeRequestTestSubblock(const CBlockIndex *summary, const std::vector<uint256> &vParents)
{
    CBlockRef block = MakeBlockRef();
    block->hashPrevBlock = summary->GetBlockHash();
    block->height = summary->height() + 1;
    block->nTime = summary->GetBlockTime() + 1;
    CDataStream ds(SER_NETWORK, PROTOCOL_VERSION);
    ds << uint8_t(DEFAULT_MINER_DATA_SUBBLOCK_VERSION) << vParents;
    block->minerData.assign(ds.begin(), ds.end());
    block->nBits = GetNextWorkRequired(summary, block.get(), Params().GetConsensus());
    CMutableTransaction coinbase;
    coinbase.vout.emplace_back(0, CScript() << OP_RETURN << block->height << std::vector<uint8_t>(MIN_TX_SIZE, 0));
    block->vtx.push_back(MakeTransactionRef(coinbase));
    block->nonce.resize(3);
    block->UpdateHeader();
    // Subblock proof of work commits to the summary it is built on
    const uint256 commitment = block->GetMiningHeaderCommitment();
    for (uint32_t n = 0; !CheckProofOfWork(
             ::GetMiningHash(commitment, block->nonce), block->hashPrevBlock, block->nBits, Params().GetConsensus());
         n++)
    {
        BOOST_REQUIRE(n < (1 << 23));
        for (unsigned int x = 0; x < block->nonce.size(); x++)
            block->nonce[x] = (n >> (x * 8)) & 255;
    }
    return block;
}

// A subblock names its parent subblocks. When one arrives and a parent is not held it is kept as an
// orphan, and the parent must be asked for from the peer that sent it.
BOOST_FIXTURE_TEST_CASE(missing_parent_of_a_received_subblock_is_requested, RegtestRequestSetup)
{
    CRequestManagerTest rman(&requester);
    requester.InitializeNodeState(node.GetId());
    nMiningForkTime = chainActive.Tip()->GetMedianTimePast();
    const CBlockIndex *summary = chainActive.Tip();
    BOOST_REQUIRE(IsUpgrade2Pending(summary));

    // The first subblock on the summary has no parent subblock, so nothing is asked for
    CBlockRef first = MakeRequestTestSubblock(summary, {});
    PV->HandleBlockMessage(&node, NetMsgType::BLOCK, first);
    BOOST_REQUIRE(tailstormForest.Contains(first->GetHash()));
    BOOST_CHECK(rman.GetMapBlkToAdd().empty());

    // A subblock whose parent is held asks for nothing
    CBlockRef child = MakeRequestTestSubblock(summary, {first->GetHash()});
    PV->HandleBlockMessage(&node, NetMsgType::BLOCK, child);
    BOOST_REQUIRE(tailstormForest.Contains(child->GetHash()));
    BOOST_CHECK(rman.GetMapBlkToAdd().empty());

    // A subblock whose parent is not held is kept, and the parent is asked for
    const uint256 missingParent = GetRandHash();
    CBlockRef orphan = MakeRequestTestSubblock(summary, {missingParent});
    PV->HandleBlockMessage(&node, NetMsgType::BLOCK, orphan);
    BOOST_REQUIRE(tailstormForest.Contains(orphan->GetHash()));
    std::map<uint256, CUnknownObj> mapQueued = rman.GetMapBlkToAdd();
    BOOST_CHECK_MESSAGE(mapQueued.count(missingParent) == 1, "the missing parent subblock was not requested");
    BOOST_CHECK_EQUAL(mapQueued.size(), mapQueued.count(missingParent));
    mapQueued.clear();

    tailstormForest.Clear();
    rman.ClearMapBlkToAdd();
    requester.MapBlocksInFlightClear();
    requester.RemoveNodeState(node.GetId());
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// Blocks in flight from the peer must not use up the count, or nothing new is requested until they are back.
BOOST_FIXTURE_TEST_CASE(next_blocks_skip_those_in_flight_from_peer, RegtestRequestSetup)
{
    CRequestManagerTest rman_access(&requester);
    IsChainNearlySyncdSet(false); // full block requests only

    // Headers for ten blocks on top of the tip, all known to the peer and none downloaded
    std::vector<CBlockIndex *> headers;
    {
        LOCK(cs_main);
        const CBlockIndex *prev = chainActive.Tip();
        for (int i = 0; i < 10; i++)
        {
            CBlockHeader header;
            header.hashPrevBlock = prev->GetBlockHash();
            header.height = prev->height() + 1;
            header.nTime = prev->GetBlockTime() + 1;
            header.nBits = prev->nBits;
            header.size = 1000;
            header.chainWork = ArithToUint256(prev->chainWork() + GetWorkForDifficultyBits(header.nBits));
            headers.push_back(AddToBlockIndex(Params(), header));
            BOOST_REQUIRE(headers.back() != nullptr);
            prev = headers.back();
        }
    }
    requester.UpdateBlockAvailability(node.GetId(), headers.back()->GetBlockHash());

    std::vector<CBlockIndex *> next;
    requester.FindNextBlocksToDownload(&node, 4, next);
    BOOST_REQUIRE_EQUAL(next.size(), 4U);
    BOOST_CHECK(next[0] == headers[0]);

    // With the first four requested, room for four more must yield the following four
    for (CBlockIndex *pindex : next)
        requester.AskFor(CInv(MSG_BLOCK, pindex->GetBlockHash()), &node, objType::BLOCK);
    requester.SendRequests();
    BOOST_REQUIRE_EQUAL(requester.GetNumBlocksInFlight(node.GetId()), 4);
    BOOST_REQUIRE_EQUAL(rman_access.GetMapBlkInfo().size(), 4U);
    next.clear();
    requester.FindNextBlocksToDownload(&node, 4, next);
    BOOST_CHECK_EQUAL(next.size(), 4U);
    for (size_t i = 0; i < next.size(); i++)
        BOOST_CHECK(next[i] == headers[4 + i]);

    // A block that turned out invalid while in flight from the peer still ends the search
    headers[1]->nStatus |= BLOCK_FAILED_VALID;
    next.clear();
    requester.FindNextBlocksToDownload(&node, 4, next);
    BOOST_CHECK(next.empty());

    // Release the requests and their references to the peer
    for (int i = 0; i < 4; i++)
        rman_access.Cleanup(CInv(MSG_BLOCK, headers[i]->GetBlockHash()));
    std::map<uint256, CUnknownObj> mapTmp;
    requester.RunBlockDeleter(mapTmp);
    rman_access.ClearNodeState(node.GetId());
    requester.MapBlocksInFlightClear();
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// A peer that has not yet delivered a block has no average response time. A block requested from it is
// not asked for again until the retry interval has passed.
BOOST_FIXTURE_TEST_CASE(block_request_to_a_peer_with_no_average_is_not_retried_at_once, RegtestRequestSetup)
{
    // Full block requests only
    const bool fGraphene = GetBoolArg("-use-grapheneblocks", true);
    const bool fThin = GetBoolArg("-use-thinblocks", true);
    const bool fCompact = GetBoolArg("-use-compactblocks", true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", false);

    CRequestManagerTest rman_access(&requester);
    {
        CNode other(INVALID_SOCKET, CAddress(ipaddress(0xa0b0c003, 10000)), "", true);
        SetConnected(other);

        // Neither source has delivered a block, and each has four other blocks in flight
        for (CNode *peer : {&node, &other})
        {
            {
                LOCK(peer->cs_nAvgBlkResponseTime);
                BOOST_REQUIRE(peer->nAvgBlkResponseTime < 0);
            }
            for (int i = 0; i < 4; i++)
                requester.MarkBlockAsInFlight(peer->GetId(), GetRandHash(), objType::BLOCK);
        }
        auto requestsSent = [&]()
        {
            return node.vLowPrioritySendMsg.size() + node.vSendMsg.size() + other.vLowPrioritySendMsg.size() +
                   other.vSendMsg.size();
        };

        const CInv inv(MSG_BLOCK, GetRandHash());
        requester.AskFor(inv, &node, objType::BLOCK);
        requester.AskFor(inv, &other, objType::BLOCK);
        requester.SendRequests();
        BOOST_REQUIRE_EQUAL(requestsSent(), 1);

        // The retry interval has not passed, so the second source is not asked yet
        requester.SendRequests();
        BOOST_CHECK_MESSAGE(requestsSent() == 1, "block request was retried before the retry interval had passed");

        // Release the request and its references to both peers
        rman_access.Cleanup(inv);
        std::map<uint256, CUnknownObj> mapTmp;
        requester.RunBlockDeleter(mapTmp);
        rman_access.ClearMapBlkToAdd();
        rman_access.ClearNodeState(node.GetId());
        rman_access.ClearNodeState(other.GetId());
        requester.MapBlocksInFlightClear();
        thinrelay.ClearBlockRelayTimer(inv.hash);
        other.vSendMsg.clear();
        other.vLowPrioritySendMsg.clear();
        ClearPrioritySendReferences(other);
    }
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
    SetBoolArg("-use-grapheneblocks", fGraphene);
    SetBoolArg("-use-thinblocks", fThin);
    SetBoolArg("-use-compactblocks", fCompact);
}

// A block request is given longer before it is made again when its peer is slow or has other blocks in flight.
// That allowance has a limit, so an unanswered request to a busy peer is still retried promptly.
BOOST_FIXTURE_TEST_CASE(block_request_to_a_busy_peer_is_retried_within_the_allowance_limit, RegtestRequestSetup)
{
    // Full block requests only
    const bool fGraphene = GetBoolArg("-use-grapheneblocks", true);
    const bool fThin = GetBoolArg("-use-thinblocks", true);
    const bool fCompact = GetBoolArg("-use-compactblocks", true);
    SetBoolArg("-use-grapheneblocks", false);
    SetBoolArg("-use-thinblocks", false);
    SetBoolArg("-use-compactblocks", false);
    CRequestManagerTest rman_access(&requester);

    // The peer answers in 1.4 seconds on average and has 26 other blocks in flight
    {
        LOCK(node.cs_nAvgBlkResponseTime);
        node.nAvgBlkResponseTime = 1.4;
    }
    for (int i = 0; i < 26; i++)
        requester.MarkBlockAsInFlight(node.GetId(), GetRandHash(), objType::SUBBLOCK);

    const CInv inv(MSG_BLOCK, GetRandHash());
    requester.AskFor(inv, &node, objType::BLOCK);
    requester.SendRequests();
    const int64_t nSent = GetStopwatchMicros();
    BOOST_REQUIRE_EQUAL(node.vLowPrioritySendMsg.size() + node.vSendMsg.size(), 1);

    std::map<uint256, CUnknownObj> mapBlkInfo = rman_access.GetMapBlkInfo();
    BOOST_REQUIRE(mapBlkInfo.count(inv.hash));
    const int64_t nAllowance = mapBlkInfo[inv.hash].lastRequestTime - nSent;
    BOOST_CHECK_MESSAGE(nAllowance <= MAX_BLK_REQUEST_RETRY_ALLOWANCE,
        strprintf("block request to a busy peer is given %d seconds beyond the retry interval, the limit is %d seconds",
            nAllowance / 1000000, MAX_BLK_REQUEST_RETRY_ALLOWANCE / 1000000));

    // Release the request and its reference to the peer
    mapBlkInfo.clear();
    rman_access.Cleanup(inv);
    std::map<uint256, CUnknownObj> mapTmp;
    requester.RunBlockDeleter(mapTmp);
    rman_access.ClearMapBlkToAdd();
    rman_access.ClearNodeState(node.GetId());
    requester.MapBlocksInFlightClear();
    thinrelay.ClearBlockRelayTimer(inv.hash);
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
    SetBoolArg("-use-grapheneblocks", fGraphene);
    SetBoolArg("-use-thinblocks", fThin);
    SetBoolArg("-use-compactblocks", fCompact);
}

// Takes the messages queued for a peer and returns the one with this command, if there is one
static bool QueuedMessage(CNode &node, const std::string &command, CSerializeData &msg)
{
    bool fFound = false;
    for (auto *queue : {&node.vSendMsg, &node.vLowPrioritySendMsg})
    {
        CSerializeData data;
        while (queue->pop_front(data))
        {
            if (data.size() < CMessageHeader::HEADER_SIZE)
                continue;
            std::string name(data.begin() + MESSAGE_START_SIZE, data.begin() + CMessageHeader::MESSAGE_SIZE_OFFSET);
            name.erase(std::remove(name.begin(), name.end(), '\000'), name.end());
            if (!fFound && name == command)
            {
                msg = data;
                fFound = true;
            }
        }
    }
    return fFound;
}

// A receiver that cannot decode a graphene block asks its sender for recovery data. The sender still
// answers for a block after sending the same peer a newer one.
BOOST_FIXTURE_TEST_CASE(graphene_recovery_is_answered_after_a_newer_block_is_sent, RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    // Two blocks the node holds, sent to the same peer as graphene and stored the way SendGrapheneBlock
    // stores them
    std::vector<uint256> vHashes;
    std::vector<uint256> vCoinbaseIds;
    for (int i = 0; i < 2; i++)
    {
        CKey key;
        key.MakeNewKey(true);
        CBlockRef block = BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
        block->nonce.resize(3);
        BOOST_REQUIRE(MineBlock(*block, 1 << 23, Params().GetConsensus()));
        CValidationState state;
        BOOST_REQUIRE(ProcessSummaryBlock(state, Params(), nullptr, block, true, nullptr, SINGLE_THREADED));
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block->GetHash());
        CGrapheneBlock sent(block, 5, 6, node.negotiatedGrapheneVersion, NegotiateFastFilterSupport(&node));
        for (const auto &tx : block->vtx)
            sent.vTxHashes256.push_back(tx->GetId());
        thinrelay.SetSentGrapheneBlocks(node.GetId(), sent);
        vHashes.push_back(block->GetHash());
        vCoinbaseIds.push_back(block->vtx[0]->GetId());
    }
    BOOST_REQUIRE(vHashes[0] != vHashes[1]);

    // The peer asks for recovery data for the newer block, then for the older block. Each reply must be for the
    // block asked for and hold that block's coinbase, the one transaction the request's filter matches.
    for (int i = 1; i >= 0; i--)
    {
        node.vSendMsg.clear();
        node.vLowPrioritySendMsg.clear();
        ClearPrioritySendReferences(node);

        CRequestGrapheneReceiverRecover request;
        request.pReceiverFilter = std::make_shared<CVariableFastFilter>(10, 0.001);
        request.pReceiverFilter->insert(vCoinbaseIds[i]);
        request.nSenderFilterPositives = 1;
        request.blockhash = vHashes[i];
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << request;
        BOOST_REQUIRE(HandleGrapheneBlockRecoveryRequest(ss, &node, 0, Params()));

        CSerializeData reply;
        BOOST_REQUIRE(QueuedMessage(node, NetMsgType::GRAPHENE_RECOVERY, reply));
        CDataStream ssReply(reply.begin() + CMessageHeader::HEADER_SIZE, reply.end(), SER_NETWORK, PROTOCOL_VERSION);
        CGrapheneReceiverRecover answer;
        ssReply >> answer;
        BOOST_CHECK(answer.blockhash == vHashes[i]);
        BOOST_REQUIRE_EQUAL(answer.vMissingTxs.size(), size_t(1));
        BOOST_CHECK(answer.vMissingTxs[0].GetId() == vCoinbaseIds[i]);
    }

    thinrelay.ClearSentGrapheneBlocks(node.GetId());
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// A peer that asks again for a block it was already sent as graphene is sent the same graphene block. Its short
// ids are made with the keys of the copy it rebuilds from, so they match the one copy the sender keeps.
BOOST_FIXTURE_TEST_CASE(graphene_block_sent_again_to_a_peer_is_the_kept_copy, RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    CKey key;
    key.MakeNewKey(true);
    CBlockRef block = BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
    block->nonce.resize(3);
    BOOST_REQUIRE(MineBlock(*block, 1 << 23, Params().GetConsensus()));
    CValidationState state;
    BOOST_REQUIRE(ProcessSummaryBlock(state, Params(), nullptr, block, true, nullptr, SINGLE_THREADED));
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block->GetHash());

    // The block was sent to the peer as graphene and stored the way SendGrapheneBlock stores it
    CGrapheneBlock sent(block, 5, 6, node.negotiatedGrapheneVersion, NegotiateFastFilterSupport(&node));
    for (const auto &tx : block->vtx)
        sent.vTxHashes256.push_back(tx->GetId());
    thinrelay.SetSentGrapheneBlocks(node.GetId(), sent);
    const uint64_t nKeptBytes = thinrelay.GetSentGrapheneBlockBytes(node.GetId());
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);

    // The peer asks for the same block again
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    if (node.fPeerWantsINV2)
        ss << CInv2(MSG_GRAPHENEBLOCK, block->GetHash());
    else
        ss << CInv(MSG_GRAPHENEBLOCK, block->GetHash());
    ss << CMemPoolInfo(5);
    BOOST_REQUIRE(HandleGrapheneBlockRequest(ss, &node, 0, Params()));

    CSerializeData reply;
    BOOST_REQUIRE_MESSAGE(QueuedMessage(node, NetMsgType::GRAPHENEBLOCK, reply),
        "a block already sent to the peer as graphene was not sent again as graphene");
    CDataStream ssKept(SER_NETWORK, PROTOCOL_VERSION);
    ssKept << sent;
    BOOST_CHECK_MESSAGE(std::string(reply.begin() + CMessageHeader::HEADER_SIZE, reply.end()) ==
                            std::string(ssKept.begin(), ssKept.end()),
        "the graphene block sent again differs from the kept copy, so its short id keys differ");
    BOOST_CHECK_EQUAL(thinrelay.GetSentGrapheneBlockBytes(node.GetId()), nKeptBytes);

    thinrelay.ClearSentGrapheneBlocks(node.GetId());
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// The graphene blocks kept for a peer are limited in bytes as well as in number, so a peer that asks for many
// large blocks does not make the sender hold them all. The newest is always kept.
BOOST_FIXTURE_TEST_CASE(sent_graphene_blocks_kept_for_a_peer_are_limited_in_bytes, RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    CKey key;
    key.MakeNewKey(true);
    CBlockRef block = BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
    CGrapheneBlock sent(block, 5, 6, node.negotiatedGrapheneVersion, NegotiateFastFilterSupport(&node));

    // The limit follows the largest block the chain allows and is never less than 10 MB. Each copy is about a
    // third of it, so five exceed it.
    const uint64_t nMaxBytes = std::max<uint64_t>(10 * 1000 * 1000, 5 * nLargestNextMaxBlockSize.load());
    sent.vTxHashes256.resize(nMaxBytes / (3 * sizeof(uint256)));
    const uint64_t nCopyBytes = sent.GetSize() + sent.vTxHashes256.size() * sizeof(uint256);
    BOOST_REQUIRE(nCopyBytes < nMaxBytes);
    BOOST_REQUIRE(5 * nCopyBytes > nMaxBytes);

    std::vector<uint256> vHashes;
    for (int i = 0; i < 5; i++)
    {
        sent.header.hashPrevBlock = GetRandHash();
        thinrelay.SetSentGrapheneBlocks(node.GetId(), sent);
        vHashes.push_back(sent.header.GetHash());
    }

    BOOST_CHECK_MESSAGE(thinrelay.GetSentGrapheneBlockBytes(node.GetId()) <= nMaxBytes,
        strprintf("%d bytes of sent graphene blocks are kept for one peer, the limit is %d",
            thinrelay.GetSentGrapheneBlockBytes(node.GetId()), nMaxBytes));
    BOOST_CHECK(thinrelay.GetSentGrapheneBlocks(node.GetId(), vHashes[0]) == nullptr);
    BOOST_CHECK(thinrelay.GetSentGrapheneBlocks(node.GetId(), vHashes[4]) != nullptr);

    // A single copy over the limit is still kept
    sent.vTxHashes256.resize(1 + nMaxBytes / sizeof(uint256));
    sent.header.hashPrevBlock = GetRandHash();
    thinrelay.SetSentGrapheneBlocks(node.GetId(), sent);
    BOOST_CHECK(thinrelay.GetSentGrapheneBlocks(node.GetId(), sent.header.GetHash()) != nullptr);
    BOOST_CHECK(thinrelay.GetSentGrapheneBlocks(node.GetId(), vHashes[4]) == nullptr);

    thinrelay.ClearSentGrapheneBlocks(node.GetId());
}

// A receiver that decodes a graphene block and lacks some of its transactions asks the sender for them by
// short id. The short ids are made with the keys of that graphene block, so the sender still finds the
// transactions after sending the same peer a newer block.
BOOST_FIXTURE_TEST_CASE(graphene_transactions_are_sent_after_a_newer_block_is_sent, RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    // Two blocks the node holds, sent to the same peer as graphene and stored the way SendGrapheneBlock
    // stores them
    std::vector<uint256> vHashes;
    std::vector<uint256> vCoinbaseIds;
    for (int i = 0; i < 2; i++)
    {
        CKey key;
        key.MakeNewKey(true);
        CBlockRef block = BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
        block->nonce.resize(3);
        BOOST_REQUIRE(MineBlock(*block, 1 << 23, Params().GetConsensus()));
        CValidationState state;
        BOOST_REQUIRE(ProcessSummaryBlock(state, Params(), nullptr, block, true, nullptr, SINGLE_THREADED));
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block->GetHash());
        CGrapheneBlock sent(block, 5, 6, node.negotiatedGrapheneVersion, NegotiateFastFilterSupport(&node));
        thinrelay.SetSentGrapheneBlocks(node.GetId(), sent);
        vHashes.push_back(block->GetHash());
        vCoinbaseIds.push_back(block->vtx[0]->GetId());
    }

    // The transaction of either block is sent when asked for by its short id
    for (int i = 0; i < 2; i++)
    {
        std::shared_ptr<CGrapheneBlock> sent = thinrelay.GetSentGrapheneBlocks(node.GetId(), vHashes[i]);
        BOOST_REQUIRE(sent != nullptr);
        std::set<uint64_t> setShortIds = {sent->pGrapheneSet->GetShortID(vCoinbaseIds[i])};
        CRequestGrapheneBlockTx request(vHashes[i], setShortIds);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << request;
        const uint64_t nSentBefore = node.txsSent();
        BOOST_REQUIRE(CRequestGrapheneBlockTx::HandleMessage(ss, &node));
        BOOST_CHECK_MESSAGE(node.txsSent() == nSentBefore + 1,
            "transaction of a graphene block was not sent after a newer block was sent to the same peer");
    }

    thinrelay.ClearSentGrapheneBlocks(node.GetId());
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// A receiver rebuilds a graphene block from transactions filed under short ids made with the keys of that
// graphene block.
BOOST_FIXTURE_TEST_CASE(graphene_block_is_rebuilt_with_its_own_short_id_keys, RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    CKey key;
    key.MakeNewKey(true);
    CBlockRef block = BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
    block->nonce.resize(3);
    BOOST_REQUIRE(MineBlock(*block, 1 << 23, Params().GetConsensus()));
    const uint256 hash = block->GetHash();

    // The graphene block as received, decoded to the one transaction of the block
    std::shared_ptr<CBlockThinRelay> pblock = std::make_shared<CBlockThinRelay>();
    *((CBlockHeader *)(pblock.get())) = block->GetBlockHeader();
    pblock->grapheneblock = std::make_shared<CGrapheneBlock>(
        block, 5, 6, node.negotiatedGrapheneVersion, NegotiateFastFilterSupport(&node));
    std::shared_ptr<CGrapheneBlock> grapheneBlock = pblock->grapheneblock;
    grapheneBlock->vTxHashes256 = {block->vtx[0]->GetId()};
    std::map<uint64_t, CTransactionRef> mapTxs;
    mapTxs[grapheneBlock->pGrapheneSet->GetShortID(block->vtx[0]->GetId())] = block->vtx[0];

    CDataStream vRecv(SER_NETWORK, PROTOCOL_VERSION);
    BOOST_CHECK_MESSAGE(
        grapheneBlock->ValidateAndRecontructBlock(hash, pblock, mapTxs, NetMsgType::GRAPHENEBLOCK, &node, vRecv),
        "graphene block was not rebuilt from transactions filed under its own short id keys");

    // The rebuilt block is handed to validation, which holds a node reference until it is done
    PV->WaitForAllValidationThreadsToStop();
    while (node.GetRefCount() != 0)
        MilliSleep(10);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == hash);

    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// A peer can send the same block as a graphene block twice, each with its own short id keys. The missing
// transactions are requested with the keys of the first, so the second is ignored while the block is rebuilt.
BOOST_FIXTURE_TEST_CASE(second_graphene_block_for_a_block_being_rebuilt_is_ignored, RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    CKey key;
    key.MakeNewKey(true);
    CBlockRef block = BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
    block->nonce.resize(3);
    BOOST_REQUIRE(MineBlock(*block, 1 << 23, Params().GetConsensus()));
    const uint256 hash = block->GetHash();

    // The first graphene block, held while its missing transactions are requested
    BOOST_REQUIRE(thinrelay.AddBlockInFlight(&node, hash, NetMsgType::GRAPHENEBLOCK));
    std::shared_ptr<CBlockThinRelay> pblock = thinrelay.SetBlockToReconstruct(&node, hash);
    pblock->grapheneblock = std::make_shared<CGrapheneBlock>(
        block, 5, 6, node.negotiatedGrapheneVersion, NegotiateFastFilterSupport(&node));
    std::shared_ptr<CGrapheneBlock> first = pblock->grapheneblock;

    CGrapheneBlock second(block, 5, 6, node.negotiatedGrapheneVersion, NegotiateFastFilterSupport(&node));
    CDataStream vRecv(SER_NETWORK, PROTOCOL_VERSION);
    vRecv << second;
    BOOST_CHECK(CGrapheneBlock::HandleMessage(vRecv, &node, 0, NetMsgType::GRAPHENEBLOCK, 0));
    BOOST_CHECK_MESSAGE(thinrelay.GetBlockToReconstruct(&node, hash) == pblock && pblock->grapheneblock == first,
        "the graphene block being rebuilt was replaced by a second one for the same block");

    thinrelay.ClearAllBlockData(&node, hash);
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// A request for the transactions of a block whose graphene data is no longer kept is answered with the block
// itself.
BOOST_FIXTURE_TEST_CASE(graphene_transactions_of_a_block_no_longer_kept_are_answered_with_the_block,
    RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    // A block the node holds, with no graphene data kept for the peer
    CKey key;
    key.MakeNewKey(true);
    CBlockRef block = BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
    block->nonce.resize(3);
    BOOST_REQUIRE(MineBlock(*block, 1 << 23, Params().GetConsensus()));
    CValidationState state;
    BOOST_REQUIRE(ProcessSummaryBlock(state, Params(), nullptr, block, true, nullptr, SINGLE_THREADED));
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block->GetHash());
    BOOST_REQUIRE(thinrelay.GetSentGrapheneBlocks(node.GetId(), block->GetHash()) == nullptr);
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();

    std::set<uint64_t> setShortIds = {1};
    CRequestGrapheneBlockTx request(block->GetHash(), setShortIds);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << request;
    BOOST_REQUIRE(CRequestGrapheneBlockTx::HandleMessage(ss, &node));

    bool fBlockSent = false;
    for (auto *queue : {&node.vSendMsg, &node.vLowPrioritySendMsg})
    {
        for (std::string msg = NetMessage(*queue); msg != "none"; msg = NetMessage(*queue))
            fBlockSent = fBlockSent || (msg == NetMsgType::BLOCK);
    }
    BOOST_CHECK_MESSAGE(fBlockSent, "transaction request for a block whose graphene data is no longer kept was not "
                                    "answered with the block");

    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// A receiver resolves a graphene block's short ids against its pools when the block arrives, and asks the
// sender for the transactions it does not have. A transaction found on arrival can leave the pools before
// the reply, when another block connects, and the block is still rebuilt.
BOOST_FIXTURE_TEST_CASE(graphene_block_is_rebuilt_after_a_resolved_transaction_leaves_the_pools, RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    // A block of a coinbase and two more transactions in canonical order: one the receiver holds on arrival and
    // one it has to ask for
    CKey key;
    key.MakeNewKey(true);
    CBlock block = *BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
    std::vector<CTransactionRef> vTxs;
    for (uint32_t i = 1; i <= 2; i++)
    {
        CMutableTransaction tx;
        tx.vin.push_back(CTxIn());
        tx.nLockTime = i;
        vTxs.push_back(MakeTransactionRef(tx));
    }
    std::sort(vTxs.begin(), vTxs.end(),
        [](const CTransactionRef &a, const CTransactionRef &b) { return a->GetId() < b->GetId(); });
    block.vtx.insert(block.vtx.end(), vTxs.begin(), vTxs.end());
    block.UpdateHeader();
    const CTransactionRef held = block.vtx[1];
    const CTransactionRef asked = block.vtx[2];
    const uint256 hash = block.GetHash();

    // The graphene block as it arrives
    BOOST_REQUIRE(thinrelay.AddBlockInFlight(&node, hash, NetMsgType::GRAPHENEBLOCK));
    std::shared_ptr<CBlockThinRelay> pblock = thinrelay.SetBlockToReconstruct(&node, hash);
    *((CBlockHeader *)(pblock.get())) = block.GetBlockHeader();
    pblock->grapheneblock = std::make_shared<CGrapheneBlock>(
        std::make_shared<const CBlock>(block), 5, 6, node.negotiatedGrapheneVersion, NegotiateFastFilterSupport(&node));
    std::shared_ptr<CGrapheneBlock> grapheneBlock = pblock->grapheneblock;

    // Its short ids are resolved against the coinbase it carries and the one transaction held, leaving one to ask
    // for
    std::map<uint64_t, CTransactionRef> mapHeld;
    std::vector<uint64_t> vShortIds;
    for (const CTransactionRef &tx : block.vtx)
    {
        vShortIds.push_back(grapheneBlock->pGrapheneSet->GetShortID(tx->GetId()));
        if (tx != asked)
            mapHeld[vShortIds.back()] = tx;
    }
    std::set<uint64_t> setAsked =
        grapheneBlock->UpdateResolvedTxsAndIdentifyMissing(mapHeld, vShortIds, node.negotiatedGrapheneVersion);
    BOOST_REQUIRE(setAsked.size() == size_t(1));
    grapheneBlock->nWaitingFor = setAsked.size();

    // The held transaction is in no pool when the reply arrives
    BOOST_REQUIRE(mempool.get(held->GetId()) == nullptr);
    std::vector<CTransaction> vAsked = {*asked};
    CGrapheneBlockTx reply(hash, vAsked);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << reply;
    BOOST_CHECK_MESSAGE(CGrapheneBlockTx::HandleMessage(ss, &node),
        "graphene block was not rebuilt after a resolved transaction left the pools");

    // The rebuilt block is handed to validation, which holds a node reference until it is done
    PV->WaitForAllValidationThreadsToStop();
    while (node.GetRefCount() != 0)
        MilliSleep(10);

    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

// A sender keeps the graphene data of the last few blocks it sent a peer. A recovery request for a block
// whose graphene data is no longer kept is answered with the block itself.
BOOST_FIXTURE_TEST_CASE(graphene_recovery_for_a_block_no_longer_kept_is_answered_with_the_block, RegtestRequestSetup)
{
    node.negotiatedGrapheneVersion = 4;

    // A block the node holds, with no graphene data kept for the peer
    CKey key;
    key.MakeNewKey(true);
    CBlockRef block = BlockAssembler(Params()).CreateNewBlock(p2pkh(key.GetPubKey().GetID()))->block;
    block->nonce.resize(3);
    BOOST_REQUIRE(MineBlock(*block, 1 << 23, Params().GetConsensus()));
    CValidationState state;
    BOOST_REQUIRE(ProcessSummaryBlock(state, Params(), nullptr, block, true, nullptr, SINGLE_THREADED));
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block->GetHash());
    BOOST_REQUIRE(thinrelay.GetSentGrapheneBlocks(node.GetId(), block->GetHash()) == nullptr);
    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();

    CRequestGrapheneReceiverRecover request;
    request.pReceiverFilter = std::make_shared<CVariableFastFilter>(1, 0.1);
    request.nSenderFilterPositives = 1;
    request.blockhash = block->GetHash();
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << request;
    HandleGrapheneBlockRecoveryRequest(ss, &node, 0, Params());

    bool fBlockSent = false;
    for (auto *queue : {&node.vSendMsg, &node.vLowPrioritySendMsg})
    {
        for (std::string msg = NetMessage(*queue); msg != "none"; msg = NetMessage(*queue))
            fBlockSent = fBlockSent || (msg == NetMsgType::BLOCK);
    }
    BOOST_CHECK_MESSAGE(fBlockSent,
        "recovery request for a block whose graphene data is no longer kept was not answered with the block");

    node.vSendMsg.clear();
    node.vLowPrioritySendMsg.clear();
    ClearPrioritySendReferences(node);
}

BOOST_AUTO_TEST_SUITE_END()
