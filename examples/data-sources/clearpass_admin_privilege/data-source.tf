# Example using the ID of the admin privilege
data "clearpass_admin_privilege" "by_id" {
  id = 1
}

# Example using the exact name of the admin privilege
data "clearpass_admin_privilege" "by_name" {
  name = "Super Administrator"
}

output "super_admin_access_type" {
  value = data.clearpass_admin_privilege.by_name.access_type
}
