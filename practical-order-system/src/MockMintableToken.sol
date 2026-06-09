// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

// OpenZeppelin 的管理员模块：
// 提供 onlyOwner 等基础权限能力。
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
// OpenZeppelin 的 ERC20 标准实现：
// 提供余额、转账、授权、代扣等标准能力。
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

// 本地测试用可增发代币：
// 作用是给综合实战项目提供一个独立可运行的支付代币，不依赖旧项目源码。
contract MockMintableToken is ERC20, Ownable {
    constructor(
        string memory name_,
        string memory symbol_,
        uint256 initialSupply
    ) ERC20(name_, symbol_) Ownable(msg.sender) {
        require(initialSupply > 0, "zero initial supply");
        _mint(msg.sender, initialSupply);
    }

    // onlyOwner 来自 OpenZeppelin Ownable。
    // 管理员可以给任意地址补测试代币。
    function mint(address to, uint256 amount) external onlyOwner {
        require(to != address(0), "zero address");
        require(amount > 0, "zero amount");
        _mint(to, amount);
    }
}
