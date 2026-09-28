# Fetch all admin privileges
data "clearpass_admin_privileges" "all" {
}

output "first_privilege_name" {
  value = data.clearpass_admin_privileges.all.admin_privileges[0].name
}

# Fetch admin privileges using a JSON filter
data "clearpass_admin_privileges" "filtered" {
  filter = "{\"name\":{\"$contains\":\"Admin\"}}"
}

output "admin_privileges" {
  value = data.clearpass_admin_privileges.filtered.admin_privileges
}
