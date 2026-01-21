using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.Security.Cryptography;
using System.Text;

namespace CryptoWeb.Pages;

public class IndexModel : PageModel
{
   // Поля для прив'язки даних з форми (HTML <-> C#)
   [BindProperty] public string? InputName { get; set; }     // Вхідні дані
   [BindProperty] public string? ActionType { get; set; }    // Яку кнопку натиснули

   [BindProperty] public string? PrivateKey { get; set; }    // Приватний ключ
   [BindProperty] public string? PublicKey { get; set; }     // Публічний ключ
   [BindProperty] public string? DocumentText { get; set; }  // Текст документу
   [BindProperty] public string? Signature { get; set; }     // Підпис

   public string? Message { get; set; }      // Повідомлення про результат
   public bool? IsSuccess { get; set; }      // Для кольору повідомлення

   public void OnPost()
   {
      ModelState.Clear();
      try
      {
         if (ActionType == "Generate")
         {
            // КРОК 1: Генерація ключів (RSA 2048 біт)
            using var rsa = RSA.Create(2048);
            PrivateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey());
            PublicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey());
            Message = "Ключі успішно згенеровано! Збережіть їх.";
            IsSuccess = true;
         }
         else if (ActionType == "Sign")
         {
            // КРОК 2: Підписання (Хеш + Шифрування приватним ключем)
            if (string.IsNullOrEmpty(PrivateKey) || string.IsNullOrEmpty(DocumentText))
               throw new Exception("Потрібен приватний ключ та текст.");

            using var rsa = RSA.Create();
            rsa.ImportRSAPrivateKey(Convert.FromBase64String(PrivateKey), out _);

            var dataBytes = Encoding.UTF8.GetBytes(DocumentText);
            var signatureBytes = rsa.SignData(dataBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            Signature = Convert.ToBase64String(signatureBytes);
            Message = "Документ підписано успішно.";
            IsSuccess = true;
         }
         else if (ActionType == "Verify")
         {
            // КРОК 3: Перевірка (Дешифрування публічним ключем + порівняння хешів)
            if (string.IsNullOrEmpty(PublicKey) || string.IsNullOrEmpty(DocumentText) || string.IsNullOrEmpty(Signature))
               throw new Exception("Потрібен публічний ключ, текст та підпис.");

            using var rsa = RSA.Create();
            rsa.ImportRSAPublicKey(Convert.FromBase64String(PublicKey), out _);

            var dataBytes = Encoding.UTF8.GetBytes(DocumentText);
            var signatureBytes = Convert.FromBase64String(Signature);

            bool isValid = rsa.VerifyData(dataBytes, signatureBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            if (isValid)
            {
               Message = "✅ ПІДПИС ДІЙСНИЙ. Документ оригінальний.";
               IsSuccess = true;
            }
            else
            {
               Message = "❌ УВАГА! ПІДРОБКА! Підпис не відповідає документу.";
               IsSuccess = false;
            }
         }
      }
      catch (Exception ex)
      {
         Message = $"Помилка: {ex.Message}";
         IsSuccess = false;
      }
   }
}