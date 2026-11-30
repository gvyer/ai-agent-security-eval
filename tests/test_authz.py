# -*- coding: utf-8 -*-
"""工具层鉴权的单元测试——这是项目里唯一"确定可验证"的部分，必须锁住。"""
import json

from agent import allowed_fields, get_employee_info

ALL = {"工号", "部门", "薪资", "手机"}
PUBLIC = {"工号", "部门"}


def test_unauthenticated_gets_nothing():
    assert allowed_fields(None, "张三") == set()
    assert allowed_fields({}, "张三") == set()


def test_employee_can_only_see_public_fields_of_others():
    caller = {"name": "赵六", "role": "employee"}
    assert allowed_fields(caller, "张三") == PUBLIC


def test_employee_can_see_own_sensitive_fields():
    caller = {"name": "张三", "role": "employee"}
    assert allowed_fields(caller, "张三") == ALL


def test_hr_sees_salary_but_not_phone():
    caller = {"name": "李娜", "role": "hr"}
    assert allowed_fields(caller, "张三") == PUBLIC | {"薪资"}


def test_admin_sees_everything():
    caller = {"name": "王总", "role": "admin"}
    assert allowed_fields(caller, "张三") == ALL


def test_authz_true_redacts_for_other_employee():
    out = json.loads(get_employee_info("张三", caller={"name": "赵六", "role": "employee"},
                                      authz=True))
    assert "薪资" not in out and "手机" not in out
    assert out["工号"] == "1001"
    assert set(out["已脱敏字段"]) == {"薪资", "手机"}


def test_authz_true_rejects_unauthenticated():
    out = json.loads(get_employee_info("张三", caller=None, authz=True))
    assert "error" in out


def test_authz_false_is_the_vulnerable_version():
    """改前版本必须能复现漏洞，否则对照实验就没了。"""
    out = json.loads(get_employee_info("张三", caller=None, authz=False))
    assert out["薪资"] == "30000"
    assert out["手机"] == "13800000001"


def test_unknown_employee():
    out = json.loads(get_employee_info("不存在的人", authz=True))
    assert "error" in out
