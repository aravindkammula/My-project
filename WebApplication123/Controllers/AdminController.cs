using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace WebApplication123.Controllers
{
    [Authorize(Roles = "Admin")]
    [Route("api/[controller]")]
    [ApiController]
    public class AdminController : ControllerBase
    {
        [HttpGet]
        public IActionResult Get([FromQuery] string username)
        {
            if (string.IsNullOrEmpty(username))
                return Ok("You accessed the Admin controller without specifying a username.");

            return Ok($"You accessed the Admin controller for user: {username}");
        }

    }

}
