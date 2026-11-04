using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Infrastructure.Persistence;

#nullable disable

namespace Infrastructure.Migrations;

[DbContext(typeof(SecurityDbContext))]
[Migration("20261105200000_AddUserAlertReadStates")]
public partial class AddUserAlertReadStates : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "UserAlertReadStates",
            columns: table => new
            {
                UserAccountId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                RecordType = table.Column<string>(type: "nvarchar(40)", maxLength: 40, nullable: false),
                RecordId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                ReadAt = table.Column<DateTime>(type: "datetime2", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_UserAlertReadStates", x => new { x.UserAccountId, x.RecordType, x.RecordId });
                table.ForeignKey("FK_UserAlertReadStates_UserAccounts_UserAccountId", x => x.UserAccountId, "UserAccounts", "Id", onDelete: ReferentialAction.Cascade);
            });
    }

    protected override void Down(MigrationBuilder migrationBuilder)
        => migrationBuilder.DropTable(name: "UserAlertReadStates");
}
