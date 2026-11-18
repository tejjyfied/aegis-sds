namespace AegisSDS.Core.Security;

/// <summary>
/// Small built-in lists used by <see cref="PasswordStrength"/>. They are deliberately compact so the app
/// stays offline and light. Words not on these lists are priced by length, so the check errs on the cautious side.
/// </summary>
internal static class WordLists
{
    /// <summary>Very common passwords, roughly most popular first. Position in the list is used as the guess rank.</summary>
    public const string CommonPasswords = @"
123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball abc123 football
monkey letmein shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael 654321 superman 1qaz2wsx
7777777 121212 000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter buster soccer harley
batman andrew tigger sunshine iloveyou 2000 charlie robert thomas hockey ranger daniel starwars 112233 george
computer michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom 777777 pass maggie 159753 aaaaaa
ginger princess joshua cheese amanda summer love ashley nicole chelsea biteme matthew access yankees 987654321
dallas austin thunder taylor matrix welcome admin administrator login passw0rd password1 password123 qwerty123
letmein1 welcome1 admin123 root toor guest test user changeme default secret sayang malaysia bismillah cintaku
kuala lumpur abcd1234 abcdef asdfghjkl zaq12wsx 1q2w3e4r 1q2w3e iloveu lovely monkey123 football1 superman1
internet service canada hello hello123 whatever nothing 11223344 987654 696969 123654 qwer1234 samsung google
facebook apple1 shop1234 store123 company 12341234 abc12345 password12 passw0rd1 p@ssw0rd p@ssword
";

    /// <summary>Everyday words. Each one is treated as a pick from a pool of roughly 8,000 words (about 13 bits).</summary>
    public const string Words = @"
the and you that was for are with his they this have from one had word but not what all were when your can said
there use each which she how their will other about out many then them these some her would make like him into
time has look two more write see number way could people than first water been call who oil its now find long
down day did get come made may part over new sound take only little work know place year live back give most very
after thing our just name good sentence man think say great where help through much before line right too mean old
any same tell boy follow came want show also around form three small set put end does another well large must big
even such because turn here why ask went men read need land different home move try kind hand picture again change
off play spell air away animal house point page letter mother answer found study still learn should world high
every near add food between own below country plant last school father keep tree never start city earth eye light
thought head under story saw left dont few while along might close something seem next hard open example begin
life always those both paper together got group often run important until children side feet car mile night walk
white sea began grow took river four carry state once book hear stop without second later miss idea enough eat
face watch far real almost let above girl sometimes mountain cut young talk soon list song being leave family body
music color stand sun question fish area mark dog horse birds problem complete room knew since ever piece told
usually friends easy heard order red door sure become top ship across today during short better best however low
hours black products happened whole measure remember early waves reached listen wind rock space covered fast
several hold himself toward five step morning passed vowel true hundred against pattern table north slowly money
map farm pulled draw voice seen cold cried plan notice south sing war ground fall king town unit figure certain
field travel wood fire upon done english road half ten fly gave box finally wait correct quickly person became
shown minutes strong verb stars front feel fact inches street decided contain course surface produce building
ocean class note nothing rest carefully scientists inside wheel stay green known island week less machine base ago
stood plane system behind ran round boat game force brought understand warm common bring explain dry though
language shape deep thousands yes clear equation yet government filled heat full hot check object rule among noun
power cannot able size dark ball material special heavy fine pair circle include built shop store sales price
stock cash bank card phone email office customer staff manager owner business invoice receipt delivery counter
till queue closed battery staple apple orange banana coffee tea rice chicken noodle lantern maple quartz zebra
tiger lion bear cat blue yellow purple pink silver gold monday tuesday wednesday thursday friday saturday sunday
january february march april june july august september october november december spring winter autumn lucky happy
sweet sugar honey cookie pizza burger pasta bread butter lemon mango durian rainbow thunder pillow window garden
bridge candle pocket ticket market jacket blanket mirror button basket rocket guitar turtle monkey pepper salt
";
}
