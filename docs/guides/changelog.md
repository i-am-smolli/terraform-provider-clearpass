---
page_title: "Changelog"
subcategory: "Release Notes"
description: |-
  Changelog for the ClearPass Terraform provider.
---

# Changelog

All notable changes to this project will be documented in this file. All dates are in dd-mm-yyyy format.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.0.10] - 28-09-2026

### Added
- Added resource for Admin Privilege (`clearpass_admin_privilege`).
- Added data sources for Admin Privilege (`clearpass_admin_privilege`, `clearpass_admin_privileges`).
- Added data sources for Network Devices (`clearpass_network_devices`).
- Added data sources for Network Device Groups (`clearpass_network_device_groups`).
- Added a guide on how to get the IDs for importing resources. 

### Fixed
- Fixed an issue where `clearpass_network_device` would return an inconsistent result error when `onconnect_enforcement` was configured as disabled.

### Changed
- Updated acceptance tests to address parameter validation and syntax issues.

### Notes
- Updated provider internal dependencies.

## [v0.0.9] - 14-04-2026

### Added
- Added tacacs resource for Enforcement Profiles.
- Added Extension Instance 
- Added Extension Instance Config

### Fixed
- tacacs_service_param was not deleted properly.

### Changed
- Added validation for the `template` attribute in the `clearpass_service` resource to restrict choices to a predefined list of valid templates, and improved markdown documentation.

### Notes
- Updated provider internal dependencies.

## [v0.0.8] - 05-03-2026

### Added
- Added data sources for Authentication Methods.
- Added data sources for Certificate Trust Lists.
- Added data sources for Enforcement Policies.
- Added data sources for Enforcement Profiles.
- Added data sources for Local Users.
- Added data sources for Roles.
- Added data sources for Role Mappings.
- Added data sources for Services.

### Fixed
- Fixed Acceptance Tests for the entire provider.

### Notes
- Updated Go module dependencies.

## [v0.0.7] - 26-02-2026

### Added
- Added more verbose error messages to api client.

### Fixed
- Sometimes `clearpass_service_cert` resource failed to import certificates from a local file.

## [v0.0.6] - 26-02-2026

### Security
- Marked `public_password` as sensitive in `clearpass_auth_method` resource to prevent credential leakage in Terraform state and logs.
- Sanitized API client error messages to prevent potential leakage of raw HTTP response bodies containing sensitive session or token data.

### Added
- Added this changelog.

### Fixed
- Fixed race condition in `clearpass_service_cert` file fetching logic during certificate import.

### Notes
- Updated provider internal dependencies.
