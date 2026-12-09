# frozen_string_literal: true

require "fileutils"

module SQLQL
  module Generators
    # Two-layer Terraform generator (`sqlql g deploy --cloud=<aws|google_cloud|azure|cloudflare>`).
    # Generates thin, editable root files under `infra/<cloud>/` referencing the
    # versioned SQLQL Terraform modules.
    class DeployGenerator
      SUPPORTED_CLOUDS = %w[aws google_cloud azure cloudflare].freeze
      SUPPORTED_CDC = %w[pg_notify pg_logical].freeze
      DEFAULT_MODULE_REF = "github.com/sqlql/sqlql//terraform"

      def initialize(
        cloud:,
        app_name: "sqlql-app",
        cdc: "pg_notify",
        db: nil,
        target_dir: ".",
        module_base: DEFAULT_MODULE_REF
      )
        @cloud = cloud.to_s.downcase
        unless SUPPORTED_CLOUDS.include?(@cloud)
          raise ArgumentError, "unsupported cloud '#{cloud}'; expected one of: #{SUPPORTED_CLOUDS.join(', ')}"
        end

        @cdc = cdc.to_s.downcase
        unless SUPPORTED_CDC.include?(@cdc)
          raise ArgumentError, "unsupported cdc '#{cdc}'; expected one of: #{SUPPORTED_CDC.join(', ')}"
        end

        @app_name = app_name.to_s
        @db = db
        @target_dir = target_dir
        @module_base = module_base
      end

      def generate
        infra_dir = File.expand_path("infra/#{@cloud}", @target_dir)
        FileUtils.mkdir_p(infra_dir)

        files = {
          "main.tf" => main_tf,
          "variables.tf" => variables_tf,
          "outputs.tf" => outputs_tf
        }

        created = []
        files.each do |name, content|
          full_path = File.join(infra_dir, name)
          File.write(full_path, content)
          created << full_path
        end
        created
      end

      private

      def module_source
        "#{@module_base}/#{@cloud}"
      end

      def main_tf
        case @cloud
        when "aws"
          <<~HCL
            module "sqlql" {
              source          = "#{module_source}"
              app_name        = var.app_name
              region          = var.region
              container_image = var.container_image
              cdc_mode        = "#{@cdc}"
              enable_iam_auth = true
            }
          HCL
        when "google_cloud"
          <<~HCL
            module "sqlql" {
              source          = "#{module_source}"
              app_name        = var.app_name
              project_id      = var.project_id
              region          = var.region
              container_image = var.container_image
              cdc_mode        = "#{@cdc}"
              enable_iam_auth = true
            }
          HCL
        when "azure"
          <<~HCL
            module "sqlql" {
              source              = "#{module_source}"
              app_name            = var.app_name
              resource_group_name = var.resource_group_name
              location            = var.location
              container_image     = var.container_image
              cdc_mode            = "#{@cdc}"
              enable_entra_auth   = true
            }
          HCL
        when "cloudflare"
          db_provider = (@db || "neon").to_s
          <<~HCL
            module "sqlql" {
              source               = "#{module_source}"
              app_name             = var.app_name
              account_id           = var.account_id
              external_db_provider = "#{db_provider}"
              external_pg_host     = var.external_pg_host
              external_pg_database = var.external_pg_database
              external_pg_password = var.external_pg_password
              cdc_mode             = "#{@cdc}"
            }
          HCL
        end
      end

      def variables_tf
        case @cloud
        when "aws"
          <<~HCL
            variable "app_name" {
              type    = string
              default = "#{@app_name}"
            }
            variable "region" {
              type    = string
              default = "ap-northeast-1"
            }
            variable "container_image" {
              type = string
            }
          HCL
        when "google_cloud"
          <<~HCL
            variable "app_name" {
              type    = string
              default = "#{@app_name}"
            }
            variable "project_id" {
              type = string
            }
            variable "region" {
              type    = string
              default = "asia-northeast1"
            }
            variable "container_image" {
              type = string
            }
          HCL
        when "azure"
          <<~HCL
            variable "app_name" {
              type    = string
              default = "#{@app_name}"
            }
            variable "resource_group_name" {
              type = string
            }
            variable "location" {
              type    = string
              default = "japaneast"
            }
            variable "container_image" {
              type = string
            }
          HCL
        when "cloudflare"
          <<~HCL
            variable "app_name" {
              type    = string
              default = "#{@app_name}"
            }
            variable "account_id" {
              type = string
            }
            variable "external_pg_host" {
              type = string
            }
            variable "external_pg_database" {
              type = string
            }
            variable "external_pg_password" {
              type      = string
              sensitive = true
            }
          HCL
        end
      end

      def outputs_tf
        case @cloud
        when "aws"
          <<~HCL
            output "writer_endpoint" { value = module.sqlql.writer_endpoint }
            output "reader_endpoint" { value = module.sqlql.reader_endpoint }
          HCL
        when "google_cloud"
          <<~HCL
            output "web_service_uri" { value = module.sqlql.web_service_uri }
            output "cloud_sql_connection_name" { value = module.sqlql.cloud_sql_connection_name }
          HCL
        when "azure"
          <<~HCL
            output "postgres_fqdn" { value = module.sqlql.postgres_fqdn }
          HCL
        when "cloudflare"
          <<~HCL
            output "hyperdrive_config_id" { value = module.sqlql.hyperdrive_config_id }
          HCL
        end
      end
    end
  end
end
