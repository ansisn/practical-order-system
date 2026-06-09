// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// OpenZeppelin 的 ERC20 标准接口：
// 提供 balanceOf / transfer / transferFrom / allowance 等标准能力。
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
// OpenZeppelin 的管理员模块：
// 提供 owner() / onlyOwner 等能力。
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
// OpenZeppelin 的暂停模块：
// 提供 whenNotPaused / _pause / _unpause 等能力。
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
// OpenZeppelin 的签名恢复工具：
// 用于从消息摘要和签名中恢复出签名人地址。
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
// OpenZeppelin 的消息哈希工具：
// 用于把原始消息哈希包装成标准的以太坊签名消息格式。
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

// 综合业务合约：签名订单支付系统
// 这个合约模拟一个真实一点的平台支付场景：
// 1. 平台后端先离线签一份订单
// 2. 用户拿签名到链上付款
// 3. 合约验签、防重放、拆分手续费
// 4. 如果发生退款，先记到 claimableRefunds，用户自己领取
contract CommerceOrderSystem is Ownable, Pausable {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    // 当前系统所使用的支付代币。
    IERC20 public immutable paymentToken;
    // 平台后端或运营签名地址。
    address public trustedSigner;
    // 平台手续费接收地址。
    address public treasury;
    // 手续费比例，单位是 bps（基点），10000 = 100%。
    uint256 public feeBps;

    // 商户白名单。
    mapping(address => bool) public approvedMerchants;
    // 已支付过的订单，防止同一订单重复执行。
    mapping(bytes32 => bool) public usedOrderIds;
    // 每个用户已使用过的 nonce，防止旧签名被重放。
    mapping(address => mapping(uint256 => bool)) public usedNonces;
    // 用户待领取退款余额。
    mapping(address => uint256) public claimableRefunds;
    // 每笔订单累计已批准退款金额，避免同一订单无限加退款。
    mapping(bytes32 => uint256) public refundedByOrder;

    // 订单支付成功事件。
    event OrderPaid(
        bytes32 indexed orderId,
        address indexed buyer,
        address indexed merchant,
        uint256 grossAmount,
        uint256 discount,
        uint256 feeAmount,
        uint256 merchantAmount,
        uint256 nonce
    );

    // 商户白名单变更事件。
    event MerchantStatusChanged(address indexed merchant, bool approved);
    // 可信签名人变更事件。
    event TrustedSignerChanged(address indexed oldSigner, address indexed newSigner);
    // 手续费地址变更事件。
    event TreasuryChanged(address indexed oldTreasury, address indexed newTreasury);
    // 手续费比例变更事件。
    event FeeBpsChanged(uint256 oldFeeBps, uint256 newFeeBps);
    // 批准退款事件。
    event RefundApproved(bytes32 indexed orderId, address indexed buyer, uint256 amount);
    // 用户领取退款事件。
    event RefundClaimed(address indexed buyer, uint256 amount);

    // 构造器：绑定代币、签名人、手续费地址和费率。
    constructor(
        address _token,
        address _trustedSigner,
        address _treasury,
        uint256 _feeBps
    ) Ownable(msg.sender) {
        require(_token != address(0), "zero token");
        require(_trustedSigner != address(0), "zero signer");
        require(_treasury != address(0), "zero treasury");
        require(_feeBps <= 2_000, "fee too high");

        paymentToken = IERC20(_token);
        trustedSigner = _trustedSigner;
        treasury = _treasury;
        feeBps = _feeBps;
    }

    // 管理员设置商户白名单状态。
    function setMerchant(address merchant, bool approved) external onlyOwner {
        require(merchant != address(0), "zero merchant");
        approvedMerchants[merchant] = approved;
        emit MerchantStatusChanged(merchant, approved);
    }

    // 管理员修改可信签名人。
    function setTrustedSigner(address newSigner) external onlyOwner {
        require(newSigner != address(0), "zero signer");
        address oldSigner = trustedSigner;
        trustedSigner = newSigner;
        emit TrustedSignerChanged(oldSigner, newSigner);
    }

    // 管理员修改手续费接收地址。
    function setTreasury(address newTreasury) external onlyOwner {
        require(newTreasury != address(0), "zero treasury");
        address oldTreasury = treasury;
        treasury = newTreasury;
        emit TreasuryChanged(oldTreasury, newTreasury);
    }

    // 管理员修改手续费比例。
    function setFeeBps(uint256 newFeeBps) external onlyOwner {
        require(newFeeBps <= 2_000, "fee too high");
        uint256 oldFeeBps = feeBps;
        feeBps = newFeeBps;
        emit FeeBpsChanged(oldFeeBps, newFeeBps);
    }

    // 管理员暂停系统。
    function pause() external onlyOwner {
        _pause();
    }

    // 管理员恢复系统。
    function unpause() external onlyOwner {
        _unpause();
    }

    // 供前端、脚本和测试使用的订单哈希函数。
    // 这份哈希把：
    // - 当前合约地址
    // - 当前链 ID
    // - 订单核心字段
    // 全部绑在一起，避免跨合约、跨链重放。
    function getOrderMessageHash(
        bytes32 orderId,
        address buyer,
        address merchant,
        uint256 grossAmount,
        uint256 discount,
        uint256 deadline,
        uint256 nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                address(this),
                block.chainid,
                orderId,
                buyer,
                merchant,
                grossAmount,
                discount,
                deadline,
                nonce
            )
        );
    }

    // 对外暴露标准的以太坊签名摘要，方便前端或脚本对齐。
    function getEthSignedOrderHash(
        bytes32 orderId,
        address buyer,
        address merchant,
        uint256 grossAmount,
        uint256 discount,
        uint256 deadline,
        uint256 nonce
    ) public view returns (bytes32) {
        return
            getOrderMessageHash(
                orderId,
                buyer,
                merchant,
                grossAmount,
                discount,
                deadline,
                nonce
            ).toEthSignedMessageHash();
    }

    // 核心支付函数：
    // 用户提交平台签过名的订单，合约链上验签并执行支付。
    function payOrder(
        bytes32 orderId,
        address merchant,
        uint256 grossAmount,
        uint256 discount,
        uint256 deadline,
        uint256 nonce,
        bytes calldata signature
    ) external whenNotPaused {
        require(approvedMerchants[merchant], "merchant not approved");
        require(deadline >= block.timestamp, "order expired");
        require(!usedOrderIds[orderId], "order already used");
        require(!usedNonces[msg.sender][nonce], "nonce already used");
        require(grossAmount > 0, "zero amount");
        require(discount <= grossAmount, "invalid discount");

        bytes32 digest = getEthSignedOrderHash(
            orderId,
            msg.sender,
            merchant,
            grossAmount,
            discount,
            deadline,
            nonce
        );

        address recoveredSigner = ECDSA.recover(digest, signature);
        require(recoveredSigner == trustedSigner, "invalid signer");

        uint256 finalAmount = grossAmount - discount;
        uint256 feeAmount = (finalAmount * feeBps) / 10_000;
        uint256 merchantAmount = finalAmount - feeAmount;

        usedOrderIds[orderId] = true;
        usedNonces[msg.sender][nonce] = true;

        // 用户先前必须对本合约做过 approve。
        bool okMerchant = paymentToken.transferFrom(msg.sender, merchant, merchantAmount);
        require(okMerchant, "merchant transfer failed");

        if (feeAmount > 0) {
            bool okFee = paymentToken.transferFrom(msg.sender, treasury, feeAmount);
            require(okFee, "fee transfer failed");
        }

        emit OrderPaid(
            orderId,
            msg.sender,
            merchant,
            grossAmount,
            discount,
            feeAmount,
            merchantAmount,
            nonce
        );
    }

    // 管理员批准退款：
    // 这里采用 pull 模式，不直接把钱 push 给用户，
    // 而是先累计到 claimableRefunds，用户再自己领取。
    function approveRefund(bytes32 orderId, address buyer, uint256 amount) external onlyOwner {
        require(usedOrderIds[orderId], "order not paid");
        require(buyer != address(0), "zero buyer");
        require(amount > 0, "zero refund");

        refundedByOrder[orderId] += amount;
        claimableRefunds[buyer] += amount;

        emit RefundApproved(orderId, buyer, amount);
    }

    // 用户自己领取退款。
    function claimRefund() external whenNotPaused {
        uint256 amount = claimableRefunds[msg.sender];
        require(amount > 0, "no refund");

        claimableRefunds[msg.sender] = 0;

        bool ok = paymentToken.transfer(msg.sender, amount);
        require(ok, "refund transfer failed");

        emit RefundClaimed(msg.sender, amount);
    }
}

