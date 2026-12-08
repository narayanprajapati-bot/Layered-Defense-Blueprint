#!/usr/bin/env python3
"""Contain a malicious source IP on both sides of the hybrid boundary."""
import ipaddress
import subprocess
import sys

import boto3

NACL_ID = "acl-0123456789abcdef0"          # public-subnet NACL (placeholder)
NFT_SET = ("inet", "edge", "blocked_v4")    # set defined in Listing 1


def validate(ip: str) -> str:
    """Return a canonical public IPv4 string or raise ValueError."""
    addr = ipaddress.ip_address(ip)
    if addr.version != 4 or not addr.is_global:
        raise ValueError(f"refusing to block non-public address: {ip}")
    return str(addr)


def block_on_prem(ip: str) -> None:
    family, table, name = NFT_SET
    subprocess.run(
        ["nft", "add", "element", family, table, name, "{", ip, "}"],
        check=True,
    )


def block_in_cloud(ip: str, rule_no: int) -> None:
    ec2 = boto3.client("ec2")
    ec2.create_network_acl_entry(
        NetworkAclId=NACL_ID, RuleNumber=rule_no, Protocol="-1",
        RuleAction="deny", Egress=False, CidrBlock=f"{ip}/32",
    )


def contain(ip: str, rule_no: int = 50) -> None:
    clean = validate(ip)
    block_on_prem(clean)
    block_in_cloud(clean, rule_no)


if __name__ == "__main__":
    contain(sys.argv[1])
