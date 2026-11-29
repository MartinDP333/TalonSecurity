using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Infrastructure.Migrations
{
    public partial class ReplaceAdminLoginTokenWithCode : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(name: "IX_AdminLoginVerifications_TokenHash", table: "AdminLoginVerifications");
            migrationBuilder.AddColumn<string>(name: "CodeSalt", table: "AdminLoginVerifications", type: "nvarchar(64)", maxLength: 64, nullable: false, defaultValue: "");
            migrationBuilder.AddColumn<int>(name: "AttemptCount", table: "AdminLoginVerifications", type: "int", nullable: false, defaultValue: 0);
            migrationBuilder.AddColumn<string>(name: "CodeHash", table: "AdminLoginVerifications", type: "nvarchar(64)", maxLength: 64, nullable: false, defaultValue: "");
            migrationBuilder.Sql("UPDATE AdminLoginVerifications SET ConfirmedAt = GETUTCDATE(), CodeSalt = '', CodeHash = '' WHERE ConfirmedAt IS NULL");
            migrationBuilder.DropColumn(name: "TokenHash", table: "AdminLoginVerifications");
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(name: "TokenHash", table: "AdminLoginVerifications", type: "nvarchar(64)", maxLength: 64, nullable: false, defaultValue: "");
            migrationBuilder.CreateIndex(name: "IX_AdminLoginVerifications_TokenHash", table: "AdminLoginVerifications", column: "TokenHash", unique: true);
            migrationBuilder.DropColumn(name: "AttemptCount", table: "AdminLoginVerifications");
            migrationBuilder.DropColumn(name: "CodeHash", table: "AdminLoginVerifications");
            migrationBuilder.DropColumn(name: "CodeSalt", table: "AdminLoginVerifications");
        }
    }
}
