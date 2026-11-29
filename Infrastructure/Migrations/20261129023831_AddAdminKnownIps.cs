using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddAdminKnownIps : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AdminKnownIps",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    UserName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: false),
                    FirstVerifiedAt = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AdminKnownIps", x => x.Id);
                    table.ForeignKey(
                        name: "FK_AdminKnownIps_Tenants_TenantId",
                        column: x => x.TenantId,
                        principalTable: "Tenants",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AdminKnownIps_TenantId_UserName_IpAddress",
                table: "AdminKnownIps",
                columns: new[] { "TenantId", "UserName", "IpAddress" },
                unique: true);
            migrationBuilder.Sql(@"
                INSERT INTO AdminKnownIps (Id, TenantId, UserName, IpAddress, FirstVerifiedAt)
                SELECT NEWID(), audit.TenantId, audit.UserName, audit.SourceIp, MIN(audit.OccurredAt)
                FROM SecurityAuditEvents AS audit
                INNER JOIN UserAccounts AS userAccount ON userAccount.UserName = audit.UserName
                INNER JOIN TenantMemberships AS membership ON membership.TenantId = audit.TenantId AND membership.UserAccountId = userAccount.Id
                WHERE audit.EventType = 'LoginSuccess'
                    AND audit.SourceIp IS NOT NULL
                    AND membership.IsActive = 1
                    AND membership.Role IN ('Admin', 'PlatformAdmin')
                GROUP BY audit.TenantId, audit.UserName, audit.SourceIp");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AdminKnownIps");
        }
    }
}
