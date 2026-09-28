---
page_title: "Importing Resources via ClearPass API Explorer"
subcategory: "Configuration Guides"
description: |-
  How to locate ClearPass resource IDs using the built-in API Explorer and import existing infrastructure into Terraform.
---

# Importing Resources via ClearPass API Explorer

This guide walks you through finding resource IDs in Aruba / HPE ClearPass Policy Manager using the built-in **API Explorer** (Swagger UI) and importing those existing resources into your Terraform configuration.

## Overview

When you import an existing ClearPass resource into Terraform (using `terraform import` or Terraform 1.5+ declarative `import` blocks), Terraform requires the resource's unique identifier:

- For most ClearPass resources (`role`, `service`, `network_device`, `enforcement_profile`, `local_user`, etc.), this is an **integer ID** (e.g., `123`, `3001`, `42`).
- For extension instances, this is a **string ID / UUID**.

In the ClearPass Policy Manager administrative web interface, objects are typically displayed by name, description, or IP address, while internal database IDs are not shown in table views. The **ClearPass API Explorer** provides a quick, interactive way to look up the exact ID for any resource.

---

## Prerequisites

Before using the API Explorer, you need:

1. **Access to ClearPass Policy Manager**: IP address or FQDN of your ClearPass appliance.
2. **An API Client**: ClearPass requires OAuth2 authentication for REST API operations.

### Creating an API Client in ClearPass

If you haven't already configured an API Client:

1. Log in to ClearPass Policy Manager as an administrator.
2. Navigate to **Administration » API Services » API Clients**.
3. Click **Add** in the top right.
4. Configure the client:
   - **Client ID**: e.g., `terraform-admin` or `api-explorer`
   - **Description**: API Client for Terraform and administrative queries
   - **Operating Mode**: Select `ClearPass REST APIs`
   - **Grant Type**: Check `Client credentials` and `Password`
   - **Operator Profile**: Select a profile with appropriate read permissions (e.g., `Read-Only Administrator` or `Super Administrator`)
   - **Access Token Lifetime**: e.g., `8 hours`
5. Click **Save**.
6. **Important**: Copy and save the **Client Secret** displayed on screen. ClearPass will not display this secret again.

---

## Accessing and Authenticating in API Explorer

ClearPass appliances include a built-in Swagger / OpenAPI UI:

1. Open your browser and navigate to:
   ```text
   https://<clearpass-fqdn-or-ip>/api-docs
   ```
   *(Alternatively, in the Policy Manager Web UI, navigate to **Administration » API Services » API Documentation**).*

2. Click the green **Authorize** button (with the padlock icon) in the top-right corner.

3. In the authorization dialog:
   - Under **OAuth2 / Client Credentials**, enter your **Client ID** and **Client Secret**.
   - Alternatively, enter a pre-generated Bearer Token.

4. Click **Authorize**, then click **Close**.

The padlock icon will now appear locked, indicating that you are authenticated and can execute requests against your ClearPass cluster.

---

## How to Find Resource IDs

There are two primary methods to retrieve resource IDs in the API Explorer:

### Method 1: Direct Name Lookup (Fastest)

Many ClearPass endpoints provide a dedicated `/name/{name}` lookup endpoint. If you know the exact name of the object as shown in the ClearPass Web UI, this is the quickest method.

1. Locate the resource group in the API Explorer (e.g., **Role**, **Service**, **NetworkDevice**).
2. Expand the `GET /api/<resource>/name/{name}` endpoint:
   - Roles: `GET /api/role/name/{name}`
   - Services: `GET /api/config/service/name/{name}`
   - Network Devices: `GET /api/network-device/name/{name}`
   - Admin Privileges: `GET /api/admin-privilege/name/{name}`
   - Network Device Groups: `GET /api/network-device-group/name/{name}`
   - Role Mappings: `GET /api/role-mapping/name/{name}`
   - Enforcement Profiles: `GET /api/enforcement-profile/name/{name}`
3. Click **Try it out**.
4. In the **name** parameter field, enter the exact name of the object (e.g., `[Employee]` or `Helpdesk`).
5. Click **Execute**.
6. The JSON response directly contains the resource object with its ID at the root:

```json
{
  "id": 123,
  "name": "Helpdesk",
  "description": "Helpdesk operator role",
  "_links": {
    "self": {
      "href": "https://clearpass.example.com/api/role/123"
    }
  }
}
```

The value `123` is the ID you need for Terraform.

---

### Method 2: Collection Query with JSON Filters

For resources that do not provide a `/name` endpoint (such as `local-user`, `auth-method`, `enforcement-policy`, `cert-trust-list`), or when searching by IP address, username, or partial name:

1. Expand the collection `GET /api/<resource>` endpoint (e.g., `GET /api/local-user` or `GET /api/network-device`).
2. Click **Try it out**.
3. In the **filter** parameter field, provide a JSON filter query:
   - **Exact name match**:
     ```json
     {"name": "Tacacs-Policy"}
     ```
   - **Username match** (for local users):
     ```json
     {"username": "admin-user"}
     ```
   - **IP address match** (for network devices):
     ```json
     {"ip_address": "10.10.10.1"}
     ```
   - **Wildcard / pattern match** (`$like`):
     ```json
     {"name": {"$like": "%Switch%"}}
     ```
   - **Status match**:
     ```json
     {"enabled": true}
     ```
4. Optional parameters:
   - **limit**: Set to `25` (default) or increase to `100` if you want to inspect multiple records.
   - **calculate_count**: Set to `true` to view the total matching records.
5. Click **Execute**.
6. Inspect the **Response body**:

```json
{
  "_embedded": {
    "items": [
      {
        "id": 42,
        "name": "Core-Switch-01",
        "ip_address": "10.10.10.1",
        "description": "Main campus core switch",
        "_links": {
          "self": {
            "href": "https://clearpass.example.com/api/network-device/42"
          }
        }
      }
    ]
  },
  "count": 1
}
```

Locate the `id` field inside `_embedded.items[0]` (or at the end of the `_links.self.href` URL). In this example, the ID is `42`.

---

## ClearPass Resource & Endpoint Reference

The following table maps each Terraform resource in this provider to its ClearPass Web UI path, API Explorer endpoint, and ID format:

| Terraform Resource | ClearPass Web UI Location | Collection GET Endpoint | Direct Name Lookup Endpoint | ID Type | Example Query / Filter |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `clearpass_admin_privilege` | Administration » Users and Privileges » Admin Privileges | `GET /api/admin-privilege` | `GET /api/admin-privilege/name/{name}` | Integer | `{"name": "Super Administrator"}` |
| `clearpass_auth_method` | Configuration » Authentication » Methods | `GET /api/auth-method` | *(Use collection filter)* | Integer | `{"name": "EAP-TLS"}` |
| `clearpass_cert_trust_list` | Administration » Certificates » Trust List | `GET /api/cert-trust-list` | *(Use collection filter)* | Integer | `{"subject_dn": {"$like": "%Root CA%"}}` |
| `clearpass_enforcement_policy` | Configuration » Enforcement » Policies | `GET /api/enforcement-policy` | *(Use collection filter)* | Integer | `{"name": "TACACS Enforcement Policy"}` |
| `clearpass_enforcement_profile` | Configuration » Enforcement » Profiles | `GET /api/enforcement-profile` | `GET /api/enforcement-profile/name/{name}` | Integer | `{"name": "Cisco-Priv15"}` |
| `clearpass_extension_instance` | Administration » Extensions » Manage Extensions | `GET /api/extension/instance` | *(Use collection filter)* | String (UUID) | List all instances |
| `clearpass_extension_instance_config` | Administration » Extensions » (Select Instance) | `GET /api/extension/instance/{id}/config` | *(Use Instance ID)* | String (UUID) | Same ID as instance |
| `clearpass_local_user` | Configuration » Identity » Local Users | `GET /api/local-user` | *(Use collection filter)* | Integer | `{"username": "admin-user"}` |
| `clearpass_network_device` | Configuration » Network » Devices | `GET /api/network-device` | `GET /api/network-device/name/{name}` | Integer | `{"ip_address": "10.10.10.1"}` |
| `clearpass_network_device_group` | Configuration » Network » Device Groups | `GET /api/network-device-group` | `GET /api/network-device-group/name/{name}` | Integer | `{"name": "Campus Switches"}` |
| `clearpass_role` | Configuration » Identity » Roles | `GET /api/role` | `GET /api/role/name/{name}` | Integer | `{"name": "[Employee]"}` |
| `clearpass_role_mapping` | Configuration » Identity » Role Mappings | `GET /api/role-mapping` | `GET /api/role-mapping/name/{name}` | Integer | `{"name": "Default Role Mapping"}` |
| `clearpass_service` | Configuration » Services | `GET /api/config/service` | `GET /api/config/service/name/{name}` | Integer | `{"name": "TACACS+ Service"}` |
| `clearpass_service_cert` | Administration » Certificates » Server Certificate | `GET /api/service-cert` | *(Use collection filter)* | Integer | List all certs |

> **Note on Service Endpoint**: ClearPass services are served under `/api/config/service`, **not** `/api/service`.

---

## Importing into Terraform

Once you have identified the resource ID, you can import the existing resource using either the modern declarative `import` block (recommended for Terraform 1.5+) or the traditional CLI command.

### Method 1: Declarative `import` Block (Terraform 1.5+)

Declarative import blocks allow Terraform to generate the required HCL code automatically.

1. Add the `import` block to your Terraform configuration:

```hcl
import {
  to = clearpass_role.helpdesk
  id = "123"
}
```

*(Note: In Terraform HCL `import` blocks, the `id` value is always provided as a string, e.g. `"123"`).*

2. Run `terraform plan` with `-generate-config-out` to create the resource configuration:

```bash
terraform plan -generate-config-out=generated_resources.tf
```

3. Review the generated file `generated_resources.tf`. Adjust descriptions, references, or formatting as needed.

4. Apply the import:

```bash
terraform apply
```

Terraform imports the resource into the state file.

---

### Method 2: CLI Command (`terraform import`)

If using the command line:

1. Create a minimal resource skeleton in your `.tf` file:

```hcl
resource "clearpass_role" "helpdesk" {
  name = "Helpdesk"
}
```

2. Run the `terraform import` command:

```bash
terraform import clearpass_role.helpdesk 123
```

3. Run `terraform plan` to view differences between your `.tf` configuration and the imported ClearPass state:

```bash
terraform plan
```

4. Update your HCL attributes (e.g. `description`) until `terraform plan` reports:
   ```text
   No changes. Your infrastructure matches the configuration.
   ```

---

## Alternative: Using Data Sources Instead of Import

Ask yourself whether you actually need to manage the lifecycle of the object with Terraform:

- **Use Import** when Terraform should **own** the resource (create, update, and delete it).
- **Use Data Sources** when the resource is managed externally (or is a built-in ClearPass system object), and you only need to **reference its ID or attributes** in other resources.

For example, built-in roles like `[Employee]` or system admin privileges do not need to be imported if you only want to attach them to services or role mappings:

```hcl
# Read existing role dynamically by name
data "clearpass_role" "employee" {
  name = "[Employee]"
}

# Reference the data source ID
resource "clearpass_role_mapping" "example" {
  name            = "AD Role Mapping"
  default_role_id = data.clearpass_role.employee.id
  # ...
}
```

---

## Command Line Alternative: cURL and `jq`

If you prefer using the terminal over a browser, you can query ClearPass using `curl` and `jq`:

```bash
# 1. Obtain an OAuth2 access token
TOKEN=$(curl -k -s -X POST "https://clearpass.example.com/api/oauth" \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "my_api_client",
    "client_secret": "my_api_secret"
  }' | jq -r .access_token)

# 2. Look up a role ID by name
curl -k -s -X GET "https://clearpass.example.com/api/role/name/Helpdesk" \
  -H "Authorization: Bearer $TOKEN" \
  | jq .id

# 3. Look up a network device ID by IP address
curl -k -s -G "https://clearpass.example.com/api/network-device" \
  -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'filter={"ip_address":"10.10.10.1"}' \
  | jq '._embedded.items[0].id'
```

---

## Tips & Troubleshooting

- **System Roles and Bracketed Names**: Built-in ClearPass system roles use square brackets (e.g., `[Employee]`, `[Guest]`, `[TACACS Super Admin]`). When querying by name or filtering, preserve the brackets:
  ```json
  {"name": "[Employee]"}
  ```
- **HTTP 401 Unauthorized**: Your session or access token has expired. In API Explorer, click **Authorize**, enter your client credentials again, and re-authorize.
- **HTTP 403 Forbidden**: The API Client's assigned Operator Profile does not have read permissions for the requested dictionary. In ClearPass, navigate to **Administration » Users and Privileges » Operator Profiles** and verify dictionary permissions.
- **HTTP 422 Unprocessable Entity**: Filter syntax error. ClearPass requires valid JSON for the `filter` parameter. Verify that property names and values are enclosed in double quotes.
