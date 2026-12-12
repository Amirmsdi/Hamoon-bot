export const COPY = {
  welcome: 'سلام، به هامون خوش آمدید.',
  back: 'سلام، خوش آمدید.',
  askKeyno: 'شماره اشتراک را وارد کنید.',
  invalid: 'شماره اشتراک معتبر نیست. لطفاً فقط رقم وارد کنید.',
  disabled: 'ثبت‌نام در حال حاضر غیرفعال است. اطلاعات شما ذخیره یا ارسال نشد.',
  cancelled: 'درخواست محلی لغو شد.',
  help: 'برای ثبت اشتراک از دکمه «ثبت اشتراک» استفاده کنید. برای راهنما با پشتیبانی تماس بگیرید.',
  unknown: 'این عملیات در دسترس نیست.',
  blocked: 'دسترسی شما به ربات مسدود شده است.',
};

export function mainMenu(isAdmin = false) {
  const rows = [
    [{ text: '📝 ثبت اشتراک', callback_data: 'register' }],
    [{ text: '📇 اشتراک‌های من', callback_data: 'my_subscriptions' }],
    [{ text: 'راهنما', callback_data: 'help' }],
  ];
  if (isAdmin) rows.push([{ text: '🛠 پنل مدیریت', callback_data: 'adm:home' }]);
  return { inline_keyboard: rows };
}
