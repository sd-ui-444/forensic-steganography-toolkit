import pytest

from forensic_toolkit.lsb_utils import set_lsb, get_lsb


def test_set_lsb_to_one():
    assert set_lsb(120, 1) == 121


def test_set_lsb_to_zero():
    assert set_lsb(121, 0) == 120


def test_get_lsb():
    assert get_lsb(120) == 0
    assert get_lsb(121) == 1


def test_set_lsb_does_not_change_existing_bit():
    assert set_lsb(120, 0) == 120
    assert set_lsb(121, 1) == 121


def test_invalid_value():
    with pytest.raises(ValueError):
        set_lsb(256, 1)


def test_invalid_bit():
    with pytest.raises(ValueError):
        set_lsb(120, 2)