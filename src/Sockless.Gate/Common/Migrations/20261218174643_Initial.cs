using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

#pragma warning disable CA1814 // Prefer jagged arrays over multidimensional

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261218174643_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "AccessPolicies",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                Name = table.Column<string>(type: "text", nullable: false),
                Kind = table.Column<string>(type: "text", nullable: false),
                Countries = table.Column<List<string>>(type: "text[]", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AccessPolicies", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "AspNetUsers",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                Role = table.Column<string>(type: "text", nullable: false),
                Enabled = table.Column<bool>(type: "boolean", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                UserName = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                NormalizedUserName = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                Email = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                NormalizedEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                EmailConfirmed = table.Column<bool>(type: "boolean", nullable: false),
                PasswordHash = table.Column<string>(type: "text", nullable: true),
                SecurityStamp = table.Column<string>(type: "text", nullable: true),
                ConcurrencyStamp = table.Column<string>(type: "text", nullable: true),
                PhoneNumber = table.Column<string>(type: "text", nullable: true),
                PhoneNumberConfirmed = table.Column<bool>(type: "boolean", nullable: false),
                TwoFactorEnabled = table.Column<bool>(type: "boolean", nullable: false),
                LockoutEnd = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                LockoutEnabled = table.Column<bool>(type: "boolean", nullable: false),
                AccessFailedCount = table.Column<int>(type: "integer", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AspNetUsers", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Audit",
            columns: table => new
            {
                Id = table.Column<long>(type: "bigint", nullable: false)
                    .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                At = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                Actor = table.Column<string>(type: "text", nullable: false),
                Action = table.Column<string>(type: "text", nullable: false),
                Target = table.Column<string>(type: "text", nullable: false),
                Before = table.Column<string>(type: "jsonb", nullable: true),
                After = table.Column<string>(type: "jsonb", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Audit", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Certificates",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                Name = table.Column<string>(type: "text", nullable: false),
                Subject = table.Column<string>(type: "text", nullable: false),
                Issuer = table.Column<string>(type: "text", nullable: false),
                Thumbprint = table.Column<string>(type: "text", nullable: false),
                DnsNames = table.Column<List<string>>(type: "text[]", nullable: false),
                NotBefore = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                NotAfter = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                ChainPem = table.Column<string>(type: "text", nullable: false),
                ChainLength = table.Column<int>(type: "integer", nullable: false),
                ProtectedKey = table.Column<string>(type: "text", nullable: false),
                UploadedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Certificates", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "AspNetUserClaims",
            columns: table => new
            {
                Id = table.Column<int>(type: "integer", nullable: false)
                    .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                UserId = table.Column<Guid>(type: "uuid", nullable: false),
                ClaimType = table.Column<string>(type: "text", nullable: true),
                ClaimValue = table.Column<string>(type: "text", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AspNetUserClaims", x => x.Id);
                table.ForeignKey(
                    name: "FK_AspNetUserClaims_AspNetUsers_UserId",
                    column: x => x.UserId,
                    principalTable: "AspNetUsers",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "AspNetUserLogins",
            columns: table => new
            {
                LoginProvider = table.Column<string>(type: "text", nullable: false),
                ProviderKey = table.Column<string>(type: "text", nullable: false),
                ProviderDisplayName = table.Column<string>(type: "text", nullable: true),
                UserId = table.Column<Guid>(type: "uuid", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AspNetUserLogins", x => new { x.LoginProvider, x.ProviderKey });
                table.ForeignKey(
                    name: "FK_AspNetUserLogins_AspNetUsers_UserId",
                    column: x => x.UserId,
                    principalTable: "AspNetUsers",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "AspNetUserTokens",
            columns: table => new
            {
                UserId = table.Column<Guid>(type: "uuid", nullable: false),
                LoginProvider = table.Column<string>(type: "text", nullable: false),
                Name = table.Column<string>(type: "text", nullable: false),
                Value = table.Column<string>(type: "text", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AspNetUserTokens", x => new { x.UserId, x.LoginProvider, x.Name });
                table.ForeignKey(
                    name: "FK_AspNetUserTokens_AspNetUsers_UserId",
                    column: x => x.UserId,
                    principalTable: "AspNetUsers",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "Hosts",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                Name = table.Column<string>(type: "text", nullable: false),
                Hostnames = table.Column<List<string>>(type: "text[]", nullable: false),
                BackendUrl = table.Column<string>(type: "text", nullable: false),
                SkipBackendTlsVerify = table.Column<bool>(type: "boolean", nullable: false),
                Enabled = table.Column<bool>(type: "boolean", nullable: false),
                AccessPolicyId = table.Column<Guid>(type: "uuid", nullable: false),
                WafEnabled = table.Column<bool>(type: "boolean", nullable: false),
                SecureHeaders = table.Column<bool>(type: "boolean", nullable: false),
                Compress = table.Column<bool>(type: "boolean", nullable: false),
                CertificateSource = table.Column<string>(type: "text", nullable: false),
                AcmeResolver = table.Column<string>(type: "text", nullable: true),
                AcmeWildcard = table.Column<bool>(type: "boolean", nullable: false),
                CertificateId = table.Column<Guid>(type: "uuid", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Hosts", x => x.Id);
                table.ForeignKey(
                    name: "FK_Hosts_AccessPolicies_AccessPolicyId",
                    column: x => x.AccessPolicyId,
                    principalTable: "AccessPolicies",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Restrict);
                table.ForeignKey(
                    name: "FK_Hosts_Certificates_CertificateId",
                    column: x => x.CertificateId,
                    principalTable: "Certificates",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Restrict);
            });

        migrationBuilder.CreateTable(
            name: "HostRoutes",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                HostId = table.Column<Guid>(type: "uuid", nullable: false),
                PathPrefix = table.Column<string>(type: "text", nullable: false),
                BackendUrl = table.Column<string>(type: "text", nullable: false),
                SkipBackendTlsVerify = table.Column<bool>(type: "boolean", nullable: false),
                StripPrefix = table.Column<bool>(type: "boolean", nullable: false),
                AccessPolicyId = table.Column<Guid>(type: "uuid", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_HostRoutes", x => x.Id);
                table.ForeignKey(
                    name: "FK_HostRoutes_AccessPolicies_AccessPolicyId",
                    column: x => x.AccessPolicyId,
                    principalTable: "AccessPolicies",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Restrict);
                table.ForeignKey(
                    name: "FK_HostRoutes_Hosts_HostId",
                    column: x => x.HostId,
                    principalTable: "Hosts",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.InsertData(
            table: "AccessPolicies",
            columns: new[] { "Id", "Countries", "Kind", "Name" },
            values: new object[,]
            {
                { new Guid("00000000-0000-0000-0000-000000000001"), new List<string>(), "Public", "Public" },
                { new Guid("00000000-0000-0000-0000-000000000002"), new List<string>(), "LanOnly", "LAN only" }
            });

        migrationBuilder.CreateIndex(
            name: "IX_AccessPolicies_Name",
            table: "AccessPolicies",
            column: "Name",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_AspNetUserClaims_UserId",
            table: "AspNetUserClaims",
            column: "UserId");

        migrationBuilder.CreateIndex(
            name: "IX_AspNetUserLogins_UserId",
            table: "AspNetUserLogins",
            column: "UserId");

        migrationBuilder.CreateIndex(
            name: "EmailIndex",
            table: "AspNetUsers",
            column: "NormalizedEmail");

        migrationBuilder.CreateIndex(
            name: "UserNameIndex",
            table: "AspNetUsers",
            column: "NormalizedUserName",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_Audit_Action",
            table: "Audit",
            column: "Action");

        migrationBuilder.CreateIndex(
            name: "IX_Audit_At",
            table: "Audit",
            column: "At");

        migrationBuilder.CreateIndex(
            name: "IX_Certificates_Name",
            table: "Certificates",
            column: "Name",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_HostRoutes_AccessPolicyId",
            table: "HostRoutes",
            column: "AccessPolicyId");

        migrationBuilder.CreateIndex(
            name: "IX_HostRoutes_HostId_PathPrefix",
            table: "HostRoutes",
            columns: new[] { "HostId", "PathPrefix" },
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_Hosts_AccessPolicyId",
            table: "Hosts",
            column: "AccessPolicyId");

        migrationBuilder.CreateIndex(
            name: "IX_Hosts_CertificateId",
            table: "Hosts",
            column: "CertificateId");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "AspNetUserClaims");

        migrationBuilder.DropTable(
            name: "AspNetUserLogins");

        migrationBuilder.DropTable(
            name: "AspNetUserTokens");

        migrationBuilder.DropTable(
            name: "Audit");

        migrationBuilder.DropTable(
            name: "HostRoutes");

        migrationBuilder.DropTable(
            name: "AspNetUsers");

        migrationBuilder.DropTable(
            name: "Hosts");

        migrationBuilder.DropTable(
            name: "AccessPolicies");

        migrationBuilder.DropTable(
            name: "Certificates");
    }
}
