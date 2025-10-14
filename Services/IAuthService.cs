using AeroCargoAPI.DTOs;

namespace AeroCargoAPI.Services
{
    public interface IAuthService
    {
        Task<ApiResponse<AuthResponseDto>> RegisterAsync(RegisterDto model);
        Task<ApiResponse<AuthResponseDto>> LoginAsync(LoginDto model);
        Task<ApiResponse<string>> LogoutAsync(string userId);
    }
}