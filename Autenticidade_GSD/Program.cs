using System.Collections.Generic;
using System.Security.Claims;
using System.Security.Principal;

// Gerencia o modelo de Claims (declarações de atributos do usuário). 
using System.Security.Claims;
// Fornece a integração com a infraestrutura de segurança do Windows. 
using System.Security.Principal;
// Atalho para utilizar as funções de Console sem repetir o nome da classe. 
using static System.Console;

// Agrupamento lógico do projeto 
namespace NetCore_Seguranca
{
    // Ponto de entrada da aplicação
    class Program
    {
        // Função principal executada ao iniciar o software
        static void Main(string[] args)
        {
            // Sinaliza o início da rotina no console
            WriteLine("===INÍCIO DO PROGRAMA===");
            // Informa ao usuário a finalidade desta ferramenta 
            WriteLine("Este programa mostra informações do usuário do Windows.\n");

            // Recupera os dados da conta que está executando o processo 
            WindowsIdentity identity = ExibeInfoIdentity();
            // Analisa o nível de acesso e papéis do usuário 
            WindowsPrincipal principal = ExibeInfoPrincipal(identity);
            // Lista detalhadamente todas as declarações de segurança (claims) 
            ExibeInfoClaims(principal.Claims);

            // Indica a conclusão das operações 
            WriteLine("\n===FIM DO PROGRAMA===");
            // Mantém o console aberto até que uma tecla seja pressionada 
            ReadLine();
        }

        // Função responsável por extrair e imprimir dados da identidade logada
        public static WindowsIdentity ExibeInfoIdentity()
        {
            // Cabeçalho da seção de identificação
            WriteLine(">>>IDENTIDADE DO USUÁRIO");
            // Descritivo da etapa atual 
            WriteLine("Aqui veremos quem está usando o computador.\n");

            // Captura o contexto do usuário atual no SO 
            WindowsIdentity identity = WindowsIdentity.GetCurrent();
            // Valida se a captura da identidade foi bem-sucedida 
            if (identity == null)
            {
                // Alerta sobre falha na identificação
                WriteLine("Não foi possível identificar o usuário");
                // Interrompe o fluxo retornando vazio 
                return null;
            }

            // Exibe a representação do objeto de identidade 
            WriteLine("Tipo da identidade (objeto do sistema):");
            WriteLine($"IdentityType: {identity}\n");

            // Imprime o login/nome completo da conta 
            WriteLine("Nome do usuário logado:");
            WriteLine($"Nome: {identity.Name}\n");

            // Checa se o login foi validado pelo sistema 
            WriteLine("O usuário está autenticado (logado corretamente)?");
            WriteLine($"Autenticado: {identity.IsAuthenticated}\n");

            // Indica o protocolo ou método usado para entrar no sistema 
            WriteLine("Tipo de autenticação usada no login:");
            WriteLine($"Tipo de Autenticação: {identity.AuthenticationType}\n");

            // Verifica se trata-se de um acesso sem identificação 
            WriteLine("O usuário é anônimo?");
            WriteLine($"É usuário Anônimo?: {identity.IsAnonymous}\n");

            // Mostra o manipulador numérico do token de segurança 
            WriteLine("Token de acesso (identificador interno do sistema):");
            WriteLine($"Token de acesso: {identity.AccessToken.DangerousGetHandle()}");

            // Divisor de seção
            WriteLine("\n---------------------------------\n");

            // Entrega o objeto de identidade para uso posterior 
            return identity;
        }

        // Função que avalia privilégios e grupos do usuário
        public static WindowsPrincipal ExibeInfoPrincipal(WindowsIdentity identity)
        {
            // Cabeçalho da seção de autorização
            WriteLine(">>>PERMISSÕES DO USUÁRIO");
            // Descritivo da etapa de verificação de poder 
            WriteLine("Agora veremos o que o usuário pode fazer no sistema.\n");

            // Define o objeto principal de segurança baseado na identidade 
            WindowsPrincipal principal = new WindowsPrincipal(identity);
            // Checa se houve problema na criação do contexto de segurança 
            if (principal == null)
            {
                // Reporta erro de permissão
                WriteLine("Erro ao obter permissões do usuário");
                // Retorna vazio em caso de erro 
                return null;
            }

            // Testa se a conta pertence ao grupo padrão de usuários 
            WriteLine("O usuário é um usuário comum?");
            WriteLine($"É Usuário? {principal.IsInRole(WindowsBuiltInRole.User)}\n");

            // Verifica se a conta possui privilégios elevados de admin 
            WriteLine("O usuário é administrador?");
            WriteLine($"É Administrador? {principal.IsInRole(WindowsBuiltInRole.Administrator)}");

            // Divisor de seção
            WriteLine("\n---------------------------------\n");
            // Retorna o objeto de autorização 
            return principal;
        }

        // Varre e lista todas as propriedades específicas (claims)
        public static void ExibeInfoClaims(IEnumerable<Claim> claims)
        {
            // Cabeçalho da seção de detalhes técnicos
            WriteLine(">>>DADOS DETALHADOS (CLAIMS)");
            // Descritivo da listagem de atributos 
            WriteLine("Aqui estão todas as informações registradas sobre o usuário.\n");

            // Itera sobre cada declaração de atributo do usuário 
            foreach (var claim in claims)
            {
                // Identifica o dono da informação 
                WriteLine("Assunto (relacionado ao usuário):");
                WriteLine($"Assunto: {claim.Subject}");

                // Mostra a autoridade que validou este dado 
                WriteLine("Quem forneceu essa informação:");
                WriteLine($"Emissor: {claim.Issuer}");

                // Informa a categoria da claim (ex: SID, Nome, Grupo) 
                WriteLine("Tipo da informação:");
                WriteLine($"Tipo: {claim.Type}");

                // Indica o formato técnico do valor (ex: string, integer) 
                WriteLine("Tipo de dado:");
                WriteLine($"Valor do Tipo: {claim.ValueType}");

                // Exibe o conteúdo real da claim 
                WriteLine("Valor da informação:");
                WriteLine($"Valor: {claim.Value}");

                // Verifica a existência de metadados adicionais 
                if (claim.Properties.Count > 0)
                {
                    WriteLine("Propriedades extras:");
                    // Lista cada par chave/valor extra 
                    foreach (var prop in claim.Properties)
                    {
                        WriteLine($"\tProperty: {prop.Key} = {prop.Value}");
                    }
                }
                // Separador individual para cada claim exibida
                WriteLine("\n-----------------------------\n");
            }
        }
    }
}