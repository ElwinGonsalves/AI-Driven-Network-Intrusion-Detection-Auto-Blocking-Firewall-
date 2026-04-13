from ids.firewall import _is_public_ip


def test_public_ip_detection() -> None:
    assert _is_public_ip("8.8.8.8") is True
    assert _is_public_ip("1.1.1.1") is True


def test_non_public_ip_detection() -> None:
    assert _is_public_ip("127.0.0.1") is False
    assert _is_public_ip("10.0.0.3") is False
    assert _is_public_ip("192.168.1.100") is False
