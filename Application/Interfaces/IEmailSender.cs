namespace Application.Interfaces;

public interface IEmailSender
{
    Task SendAsync(string destination, string subject, string body, CancellationToken cancellationToken = default);
}
