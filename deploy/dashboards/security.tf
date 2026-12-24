# Db2 LUW Security dashboard: db2audit activity, the Db2 LUW analog
# of IBM i's QAUDJRN-based security.tf dashboard (see
# ibmireceiver/deploy/dashboards/security.tf).
#
# Needs logs.db2_audit enabled, which in turn needs a database-level
# audit policy already applied (NOT the legacy instance-level
# `db2audit configure`/`start` — confirmed live that path never
# captures GRANT/REVOKE or an authorization-check failure on a
# database object, see logs_db2audit.go's own doc comment and
# config.example.yaml):
#   db2 "CREATE AUDIT POLICY L9AUDIT CATEGORIES SECMAINT STATUS BOTH, CHECKING STATUS BOTH, AUDIT STATUS BOTH ERROR TYPE NORMAL"
#   db2 "AUDIT DATABASE USING POLICY L9AUDIT"
#
# CHECKING is the real Db2 LUW equivalent of QAUDJRN's AF
# (authority-failure) entries — it fires on every authorization check,
# success or failure, confirmed live (a denied SELECT on a restricted
# table produced a CHECKING_OBJECT record with db2.audit.status=-551,
# matching SQL0551N). SECMAINT is the equivalent of QAUDJRN's CA
# (authority-change) entries — GRANT/REVOKE/IMPLICIT_GRANT, confirmed
# live with real grantor/grantee attribution.
#
# Every panel uses query_type = "log_json" (filter -> window_aggregate
# pipeline over attributes['db2.audit.*']), same rationale as
# ibmireceiver's own security.tf: execution-validated via
# validate_dashboard against live data (status "valid_with_data" on
# every query panel), not just lint-checked.
#
# Already created live via create_dashboard (same panel set as below,
# MCP direct, since this repo has no tenant credentials/tfvars to run
# terraform apply in this environment): id
# 8c8caae7-8fd1-4e69-9ecf-febd83957746. Reconcile this resource into
# state before the next apply, or it will create a duplicate:
#   terraform import last9_dashboard.db2luw_security 8c8caae7-8fd1-4e69-9ecf-febd83957746

resource "last9_dashboard" "db2luw_security" {
  name   = "Db2 LUW — Security (Audit Facility)"
  region = var.region

  metadata {
    tags = ["db2luw", "security", "audit"]
  }

  panel {
    name = "Authorization checks"
    visualization {
      type       = "section"
      full_width = true
    }
  }

  panel {
    name = "Authorization checks per minute, denied vs allowed"
    layout {
      x = 0
      y = 1
      w = 24
      h = 8
    }
    visualization {
      type = "timeseries"
      timeseries_config { display_type = "line" }
    }
    query {
      name             = "A"
      telemetry        = "logs"
      query_type       = "log_json"
      legend_type      = "custom"
      legend_value     = "{{outcome}}"
      legend_placement = "right"
      expr = jsonencode([
        {
          type = "filter"
          query = {
            "$and" = [
              { "$eq" = ["attributes['db2.audit.category']", "checking"] }
            ]
          }
        },
        {
          type    = "parse"
          parser  = "regexp"
          field   = "Body"
          pattern = "\\((?P<outcome>allowed|denied)\\)"
        },
        {
          type     = "window_aggregate"
          function = { "$count" = [] }
          as       = "count"
          window   = ["1", "minutes"]
          groupby = {
            "attributes['outcome']" = "outcome"
          }
        }
      ])
    }
  }

  panel {
    name = "Denied authorization checks per minute, by user"
    layout {
      x = 0
      y = 9
      w = 12
      h = 8
    }
    visualization {
      type = "timeseries"
      timeseries_config { display_type = "line" }
    }
    query {
      name             = "A"
      telemetry        = "logs"
      query_type       = "log_json"
      legend_type      = "custom"
      legend_value     = "{{auth_id}}"
      legend_placement = "right"
      expr = jsonencode([
        {
          type = "filter"
          query = {
            "$and" = [
              { "$eq" = ["attributes['db2.audit.category']", "checking"] },
              { "$neq" = ["attributes['db2.audit.status']", "0"] }
            ]
          }
        },
        {
          type     = "window_aggregate"
          function = { "$count" = [] }
          as       = "count"
          window   = ["1", "minutes"]
          groupby = {
            "attributes['db2.audit.auth_id']" = "auth_id"
          }
        }
      ])
    }
  }

  panel {
    name = "Denied authorization checks per minute, by object"
    layout {
      x = 12
      y = 9
      w = 12
      h = 8
    }
    visualization {
      type = "timeseries"
      timeseries_config { display_type = "line" }
    }
    query {
      name             = "A"
      telemetry        = "logs"
      query_type       = "log_json"
      legend_type      = "custom"
      legend_value     = "{{object_name}}"
      legend_placement = "right"
      expr = jsonencode([
        {
          type = "filter"
          query = {
            "$and" = [
              { "$eq" = ["attributes['db2.audit.category']", "checking"] },
              { "$neq" = ["attributes['db2.audit.status']", "0"] }
            ]
          }
        },
        {
          type     = "window_aggregate"
          function = { "$count" = [] }
          as       = "count"
          window   = ["1", "minutes"]
          groupby = {
            "attributes['db2.audit.object_name']" = "object_name"
          }
        }
      ])
    }
  }

  panel {
    name = "Privilege changes"
    visualization {
      type       = "section"
      full_width = true
    }
  }

  panel {
    name = "Grants and revokes per minute, by event"
    layout {
      x = 0
      y = 18
      w = 12
      h = 8
    }
    visualization {
      type = "timeseries"
      timeseries_config { display_type = "line" }
    }
    query {
      name             = "A"
      telemetry        = "logs"
      query_type       = "log_json"
      legend_type      = "custom"
      legend_value     = "{{event}}"
      legend_placement = "right"
      expr = jsonencode([
        {
          type = "filter"
          query = {
            "$and" = [
              { "$eq" = ["attributes['db2.audit.category']", "secmaint"] }
            ]
          }
        },
        {
          type     = "window_aggregate"
          function = { "$count" = [] }
          as       = "count"
          window   = ["1", "minutes"]
          groupby = {
            "attributes['db2.audit.event']" = "event"
          }
        }
      ])
    }
  }

  panel {
    name = "Grants and revokes per minute, by grantor"
    layout {
      x = 12
      y = 18
      w = 12
      h = 8
    }
    visualization {
      type = "timeseries"
      timeseries_config { display_type = "line" }
    }
    query {
      name             = "A"
      telemetry        = "logs"
      query_type       = "log_json"
      legend_type      = "custom"
      legend_value     = "{{grantor}}"
      legend_placement = "right"
      expr = jsonencode([
        {
          type = "filter"
          query = {
            "$and" = [
              { "$eq" = ["attributes['db2.audit.category']", "secmaint"] }
            ]
          }
        },
        {
          type     = "window_aggregate"
          function = { "$count" = [] }
          as       = "count"
          window   = ["1", "minutes"]
          groupby = {
            "attributes['db2.audit.grantor']" = "grantor"
          }
        }
      ])
    }
  }

  panel {
    name = "All audit activity (volume overview)"
    visualization {
      type       = "section"
      full_width = true
    }
  }

  panel {
    name = "Audit log records per minute, by category"
    layout {
      x = 0
      y = 27
      w = 24
      h = 8
    }
    visualization {
      type = "timeseries"
      timeseries_config { display_type = "area" }
    }
    query {
      name             = "A"
      telemetry        = "logs"
      query_type       = "log_json"
      legend_type      = "custom"
      legend_value     = "{{category}}"
      legend_placement = "right"
      expr = jsonencode([
        {
          type = "filter"
          query = {
            "$and" = [
              { "$neq" = ["attributes['db2.audit.category']", ""] }
            ]
          }
        },
        {
          type     = "window_aggregate"
          function = { "$count" = [] }
          as       = "count"
          window   = ["1", "minutes"]
          groupby = {
            "attributes['db2.audit.category']" = "category"
          }
        }
      ])
    }
  }
}
