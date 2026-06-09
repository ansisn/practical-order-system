// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {CommerceOrderSystem} from "../src/CommerceOrderSystem.sol";
import {MockMintableToken} from "../src/MockMintableToken.sol";

// 综合实战测试：
// 这一组测试模拟一个真实一点的业务闭环：
// 商户入驻 -> 平台签订单 -> 用户 approve -> 链上支付 -> 防重放 -> 退款领取
contract CommerceOrderSystemTest is Test {
    MockMintableToken public token;
    CommerceOrderSystem public system;

    // operatorPk 是平台离线签名私钥。
    // vm.sign 是 Foundry 提供的测试工具函数：
    // 可以用一个测试私钥直接对 digest 进行签名，模拟链下签名过程。
    uint256 public operatorPk = 0xA11CE123;
    address public operator;

    address public buyer = address(0xB001);
    address public merchant = address(0xCAFE);
    address public treasury = address(0xFEE1);
    address public attacker = address(0xBAD1);

    uint256 public constant INITIAL_SUPPLY = 1_000_000 ether;
    uint256 public constant BUYER_BALANCE = 5_000 ether;
    uint256 public constant FEE_BPS = 500; // 5%

    function setUp() public {
        operator = vm.addr(operatorPk);

        token = new MockMintableToken("USD Mock", "USDM", INITIAL_SUPPLY);
        system = new CommerceOrderSystem(address(token), operator, treasury, FEE_BPS);

        token.mint(buyer, BUYER_BALANCE);
        token.mint(address(system), 2_000 ether);

        system.setMerchant(merchant, true);
    }

    // 生成一份与合约规则一致的订单签名。
    function signOrder(
        bytes32 orderId,
        address orderBuyer,
        address orderMerchant,
        uint256 grossAmount,
        uint256 discount,
        uint256 deadline,
        uint256 nonce
    ) internal view returns (bytes memory) {
        bytes32 digest = system.getEthSignedOrderHash(
            orderId,
            orderBuyer,
            orderMerchant,
            grossAmount,
            discount,
            deadline,
            nonce
        );

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(operatorPk, digest);
        return abi.encodePacked(r, s, v);
    }

    // 测试作用：验证一笔完整的真实订单支付流程。
    function test_PayOrderFullFlow() public {
        bytes32 orderId = keccak256("ORDER-1001");
        uint256 grossAmount = 1_000 ether;
        uint256 discount = 100 ether;
        uint256 deadline = block.timestamp + 1 days;
        uint256 nonce = 1;

        bytes memory signature = signOrder(
            orderId,
            buyer,
            merchant,
            grossAmount,
            discount,
            deadline,
            nonce
        );

        uint256 finalAmount = grossAmount - discount;
        uint256 expectedFee = (finalAmount * FEE_BPS) / 10_000;
        uint256 expectedMerchantAmount = finalAmount - expectedFee;

        vm.startPrank(buyer);
        token.approve(address(system), grossAmount);
        system.payOrder(orderId, merchant, grossAmount, discount, deadline, nonce, signature);
        vm.stopPrank();

        assertEq(token.balanceOf(buyer), BUYER_BALANCE - finalAmount);
        assertEq(token.balanceOf(merchant), expectedMerchantAmount);
        assertEq(token.balanceOf(treasury), expectedFee);
        assertTrue(system.usedOrderIds(orderId));
        assertTrue(system.usedNonces(buyer, nonce));
    }

    // 测试作用：验证商户不在白名单时，订单不能支付。
    function test_RevertWhen_MerchantNotApproved() public {
        bytes32 orderId = keccak256("ORDER-1002");
        address fakeMerchant = address(0x1234);
        uint256 deadline = block.timestamp + 1 days;

        bytes memory signature = signOrder(orderId, buyer, fakeMerchant, 100 ether, 0, deadline, 2);

        vm.startPrank(buyer);
        token.approve(address(system), 100 ether);
        vm.expectRevert("merchant not approved");
        system.payOrder(orderId, fakeMerchant, 100 ether, 0, deadline, 2, signature);
        vm.stopPrank();
    }

    // 测试作用：验证同一订单不能重复执行。
    function test_RevertWhen_OrderReplay() public {
        bytes32 orderId = keccak256("ORDER-1003");
        uint256 deadline = block.timestamp + 1 days;
        bytes memory signature = signOrder(orderId, buyer, merchant, 300 ether, 20 ether, deadline, 3);

        vm.startPrank(buyer);
        token.approve(address(system), 300 ether);
        system.payOrder(orderId, merchant, 300 ether, 20 ether, deadline, 3, signature);

        vm.expectRevert("order already used");
        system.payOrder(orderId, merchant, 300 ether, 20 ether, deadline, 3, signature);
        vm.stopPrank();
    }

    // 测试作用：验证 nonce 不能重复使用，防止不同 orderId 复用旧签名流程。
    function test_RevertWhen_NonceReplay() public {
        bytes32 orderId1 = keccak256("ORDER-1004-A");
        bytes32 orderId2 = keccak256("ORDER-1004-B");
        uint256 deadline = block.timestamp + 1 days;
        uint256 nonce = 4;

        bytes memory signature1 = signOrder(orderId1, buyer, merchant, 200 ether, 0, deadline, nonce);
        bytes memory signature2 = signOrder(orderId2, buyer, merchant, 250 ether, 10 ether, deadline, nonce);

        vm.startPrank(buyer);
        token.approve(address(system), 500 ether);
        system.payOrder(orderId1, merchant, 200 ether, 0, deadline, nonce, signature1);

        vm.expectRevert("nonce already used");
        system.payOrder(orderId2, merchant, 250 ether, 10 ether, deadline, nonce, signature2);
        vm.stopPrank();
    }

    // 测试作用：验证别人不能冒用买家的签名去消费。
    function test_RevertWhen_SignatureBoundToAnotherBuyer() public {
        bytes32 orderId = keccak256("ORDER-1005");
        uint256 deadline = block.timestamp + 1 days;
        bytes memory signature = signOrder(orderId, buyer, merchant, 100 ether, 0, deadline, 5);

        token.mint(attacker, 500 ether);

        vm.startPrank(attacker);
        token.approve(address(system), 100 ether);
        vm.expectRevert("invalid signer");
        system.payOrder(orderId, merchant, 100 ether, 0, deadline, 5, signature);
        vm.stopPrank();
    }

    // 测试作用：验证订单过期后不能再支付。
    function test_RevertWhen_OrderExpired() public {
        bytes32 orderId = keccak256("ORDER-1006");
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = signOrder(orderId, buyer, merchant, 100 ether, 0, deadline, 6);

        // vm.warp 是 Foundry 提供的测试工具函数。
        // 作用：把当前区块时间修改到指定时间，模拟订单过期。
        vm.warp(block.timestamp + 2 hours);

        vm.startPrank(buyer);
        token.approve(address(system), 100 ether);
        vm.expectRevert("order expired");
        system.payOrder(orderId, merchant, 100 ether, 0, deadline, 6, signature);
        vm.stopPrank();
    }

    // 测试作用：验证管理员暂停后，支付入口会被拦住。
    function test_PauseBlocksPayOrder() public {
        bytes32 orderId = keccak256("ORDER-1007");
        uint256 deadline = block.timestamp + 1 days;
        bytes memory signature = signOrder(orderId, buyer, merchant, 100 ether, 0, deadline, 7);

        system.pause();

        vm.startPrank(buyer);
        token.approve(address(system), 100 ether);
        vm.expectRevert();
        system.payOrder(orderId, merchant, 100 ether, 0, deadline, 7, signature);
        vm.stopPrank();
    }

    // 测试作用：验证退款采用 pull 模式，管理员批准后，用户自己领取。
    function test_RefundPullFlow() public {
        bytes32 orderId = keccak256("ORDER-1008");
        uint256 grossAmount = 500 ether;
        uint256 discount = 50 ether;
        uint256 deadline = block.timestamp + 1 days;
        uint256 nonce = 8;

        bytes memory signature = signOrder(orderId, buyer, merchant, grossAmount, discount, deadline, nonce);

        vm.startPrank(buyer);
        token.approve(address(system), grossAmount);
        system.payOrder(orderId, merchant, grossAmount, discount, deadline, nonce, signature);
        vm.stopPrank();

        uint256 buyerBeforeRefund = token.balanceOf(buyer);

        system.approveRefund(orderId, buyer, 120 ether);
        assertEq(system.claimableRefunds(buyer), 120 ether);

        vm.prank(buyer);
        system.claimRefund();

        assertEq(system.claimableRefunds(buyer), 0);
        assertEq(token.balanceOf(buyer), buyerBeforeRefund + 120 ether);
    }

    // 测试作用：验证未支付订单不能批准退款。
    function test_RevertWhen_ApproveRefundForUnpaidOrder() public {
        bytes32 unpaidOrderId = keccak256("ORDER-UNPAID");

        vm.expectRevert("order not paid");
        system.approveRefund(unpaidOrderId, buyer, 100 ether);
    }

    // 测试作用：验证没有可退款余额时不能领取。
    function test_RevertWhen_ClaimWithoutRefund() public {
        vm.prank(buyer);
        vm.expectRevert("no refund");
        system.claimRefund();
    }
}
